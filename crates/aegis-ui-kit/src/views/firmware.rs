use crate::shell::ToolView;
use crate::theme::*;
use aegis_core::AegisEngine;
use aegis_core::model::BiosReport;
use gpui::prelude::FluentBuilder;
use gpui::*;
use std::sync::Arc;

/// Embeddable BIOS / UEFI / Secure Boot / firmware-attributes / fwupd HSI view.
/// Can be embedded inside a Control Panel or launched standalone via `aegis-firmware`.
pub struct FirmwareView {
    engine: Arc<AegisEngine>,
    bios: BiosReport,
    refreshing: bool,
    status_banner: Option<(bool, String)>,
    last_refresh_label: String,
}

impl FirmwareView {
    pub fn new(_cx: &mut Context<Self>) -> Self {
        Self::with_engine(Arc::new(AegisEngine::default()))
    }

    pub fn with_engine(engine: Arc<AegisEngine>) -> Self {
        let bios = engine.inspect_bios();
        let last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
        Self {
            engine,
            bios,
            refreshing: false,
            status_banner: None,
            last_refresh_label,
        }
    }

    pub fn secure_boot_enabled(&self) -> bool {
        self.bios.secure_boot_enabled
    }

    fn trigger_reboot_firmware(&mut self, cx: &mut Context<Self>) {
        self.status_banner = Some((true, "Requesting UEFI/BIOS reboot via Polkit...".into()));
        cx.notify();
        let eng = Arc::clone(&self.engine);
        cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            let outcome = cx
                .background_executor()
                .spawn(async move { eng.execute_action("reboot-firmware", true) })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.status_banner = Some((outcome.success, outcome.message));
                cx.notify();
            });
        })
        .detach();
    }
}

impl ToolView for FirmwareView {
    fn tool_title(&self) -> String {
        "BIOS & Hardware Firmware Security (HSI)".into()
    }

    fn tool_subtitle(&self) -> String {
        format!(
            "{} {} · Secure Boot: {}",
            self.bios.board_vendor,
            self.bios.board_name,
            if self.bios.secure_boot_enabled {
                "ENABLED"
            } else {
                "DISABLED"
            }
        )
    }

    fn last_refresh_label(&self) -> String {
        self.last_refresh_label.clone()
    }

    fn is_refreshing(&self) -> bool {
        self.refreshing
    }

    fn trigger_refresh(&mut self, cx: &mut Context<Self>) {
        if self.refreshing {
            return;
        }
        self.refreshing = true;
        cx.notify();

        let eng = Arc::clone(&self.engine);
        cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            let bios = cx
                .background_executor()
                .spawn(async move { eng.inspect_bios() })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.bios = bios;
                view.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                view.refreshing = false;
                cx.notify();
            });
        })
        .detach();
    }
}

impl Render for FirmwareView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .gap_4()
            .when_some(self.status_banner.clone(), |el, (ok, msg)| {
                el.child(render_inline_banner(
                    ok,
                    msg,
                    "fw-banner-dismiss",
                    cx.listener(|this, _, _window, cx| {
                        this.status_banner = None;
                        cx.notify();
                    }),
                ))
            })
            // Board & BIOS card
            .child(
                div()
                    .p_4()
                    .rounded(px(12.0))
                    .bg(rgb(BG_CARD))
                    .border_1()
                    .border_color(rgb(BORDER_SUBTLE))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_base()
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .child(format!(
                                        "{} {}",
                                        self.bios.board_vendor, self.bios.board_name
                                    )),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(format!(
                                        "BIOS: {} {} ({}) · Secure Boot: {} · Setup Mode: {}",
                                        self.bios.bios_vendor,
                                        self.bios.bios_version,
                                        self.bios.bios_date,
                                        if self.bios.secure_boot_enabled {
                                            "ENABLED"
                                        } else {
                                            "DISABLED"
                                        },
                                        self.bios.setup_mode
                                    )),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(if self.bios.firmware_attributes_supported {
                                        COL_OK
                                    } else {
                                        TEXT_MUTED
                                    }))
                                    .child(if self.bios.firmware_attributes_supported {
                                        format!(
                                            "OS-to-BIOS /sys/class/firmware-attributes supported ({} settings)",
                                            self.bios.firmware_attributes.len()
                                        )
                                    } else {
                                        "OS-to-BIOS /sys/class/firmware-attributes not exposed by this consumer board (enterprise HP/Dell/ThinkPad auto-detected when present).".into()
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .id("btn-fw-reboot-uefi")
                            .px_3()
                            .py(px(7.0))
                            .rounded(px(8.0))
                            .bg(rgb(BG_ELEVATED))
                            .border_1()
                            .border_color(rgb(BORDER_SUBTLE))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(BG_HOVER)))
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(TEXT_PRIMARY))
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.trigger_reboot_firmware(cx);
                            }))
                            .child("Reboot to UEFI/BIOS (Polkit)"),
                    ),
            )
            // Firmware attributes (if supported)
            .when(!self.bios.firmware_attributes.is_empty(), |el| {
                el.child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(TEXT_PRIMARY))
                        .child("Exposed BIOS Firmware Attributes"),
                )
                .children(self.bios.firmware_attributes.iter().take(40).map(|a| {
                    div()
                        .px_4()
                        .py_3()
                        .rounded(px(10.0))
                        .bg(rgb(BG_CARD))
                        .border_1()
                        .border_color(rgb(BORDER_SUBTLE))
                        .flex()
                        .justify_between()
                        .text_xs()
                        .child(
                            div()
                                .text_color(rgb(TEXT_PRIMARY))
                                .child(format!("{}/{}", a.driver, a.name)),
                        )
                        .child(div().text_color(rgb(ACCENT_BLUE)).child(a.current_value.clone()))
                }))
            })
            // fwupd HSI hardware checks
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(TEXT_PRIMARY))
                    .child(
                        self.bios
                            .hsi_summary
                            .clone()
                            .unwrap_or_else(|| "fwupd Host Security ID (HSI) Checks".into()),
                    ),
            )
            .children(self.bios.hsi_items.iter().map(|item| {
                let (fg, bg) = severity_colors(item.status);
                div()
                    .px_4()
                    .py_2()
                    .rounded(px(6.0))
                    .bg(rgb(BG_CARD))
                    .border_1()
                    .border_color(rgb(BORDER_SUBTLE))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(TEXT_PRIMARY))
                            .child(item.title.clone()),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(item.detail.clone()),
                            )
                            .child(render_badge(item.status.label(), fg, bg)),
                    )
            }))
    }
}
