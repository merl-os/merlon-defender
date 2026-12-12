use crate::shell::ToolView;
use crate::theme::*;
use aegis_core::AegisEngine;
use aegis_core::dns_config::{
    self, DnsLiveState, DnsMode, DnsProtocol, DnsProvider, DnsSettings, FilterLevel,
};
use aegis_core::model::ActionOutcome;
use gpui::prelude::FluentBuilder;
use gpui::*;
use std::sync::Arc;

/// Embeddable GNOME Libadwaita Dark DNS & Blocky Configuration view.
/// Lets the user enable/disable Blocky safely, select DNS transport (DoH/DoT),
/// pick a DNS provider, and choose HaGeZi filtering strictness.
pub struct DnsView {
    engine: Arc<AegisEngine>,
    live: DnsLiveState,
    draft: DnsSettings,
    refreshing: bool,
    applying: bool,
    status_banner: Option<(bool, String)>,
    last_refresh_label: String,
}

impl DnsView {
    pub fn new(_cx: &mut Context<Self>) -> Self {
        Self::with_engine(Arc::new(AegisEngine::default()))
    }

    pub fn with_engine(engine: Arc<AegisEngine>) -> Self {
        let live = engine.dns_state();
        let draft = live.settings.clone();
        let last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
        Self {
            engine,
            live,
            draft,
            refreshing: false,
            applying: false,
            status_banner: None,
            last_refresh_label,
        }
    }

    fn has_unsaved_changes(&self) -> bool {
        self.draft != self.live.settings
    }

    fn run_dns_op(
        &mut self,
        label: String,
        sync_draft_on_success: bool,
        op: impl FnOnce(Arc<AegisEngine>) -> ActionOutcome + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        self.applying = true;
        self.status_banner = Some((true, format!("{label}...")));
        cx.notify();

        let eng = Arc::clone(&self.engine);
        cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            let (outcome, next_live) = cx
                .background_executor()
                .spawn(async move {
                    let out = op(Arc::clone(&eng));
                    let st = eng.dns_state();
                    (out, st)
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.applying = false;
                view.status_banner = Some((outcome.success, outcome.message));
                view.live = next_live;
                if outcome.success && sync_draft_on_success {
                    view.draft = view.live.settings.clone();
                }
                view.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                cx.notify();
            });
        })
        .detach();
    }

    fn apply_draft(&mut self, cx: &mut Context<Self>) {
        let settings = self.draft.clone();
        self.run_dns_op(
            format!(
                "Applying DNS ({} · {}) via Polkit",
                settings.mode.label(),
                settings.provider.label()
            ),
            true,
            move |eng| dns_config::apply_dns_settings(&settings, &eng.config, true),
            cx,
        );
    }

    fn quick_toggle_blocky(&mut self, enable: bool, cx: &mut Context<Self>) {
        let mut target = self.live.settings.clone();
        target.mode = if enable {
            DnsMode::Blocky
        } else {
            DnsMode::DirectDot
        };
        self.draft.mode = target.mode;
        let label = if enable {
            "Enabling Blocky DNS proxy via Polkit".into()
        } else {
            "Disabling Blocky safely (switching to Direct DoT) via Polkit".into()
        };
        self.run_dns_op(
            label,
            true,
            move |eng| dns_config::apply_dns_settings(&target, &eng.config, true),
            cx,
        );
    }
}

impl ToolView for DnsView {
    fn tool_title(&self) -> String {
        "DNS & Blocky Privacy Filter".into()
    }

    fn tool_subtitle(&self) -> String {
        format!(
            "{} · {} · Filter: {}",
            self.live.settings.mode.label(),
            self.live.settings.provider.label(),
            self.live.settings.filter_level.label()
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
            let st = cx
                .background_executor()
                .spawn(async move { eng.dns_state() })
                .await;

            let _ = this.update(cx, |view, cx| {
                let dirty = view.has_unsaved_changes();
                view.live = st;
                if !dirty {
                    view.draft = view.live.settings.clone();
                }
                view.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                view.refreshing = false;
                cx.notify();
            });
        })
        .detach();
    }
}

impl Render for DnsView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let dirty = self.has_unsaved_changes();
        let blocky_on = self.live.blocky_service_active;
        let filtering_paused = self.live.blocky_blocking_enabled == Some(false);

        let (blk_fg, blk_bg, blk_badge) = if blocky_on {
            if filtering_paused {
                (COL_WARN, COL_WARN_BG, "BLOCKY ON · PAUSED")
            } else {
                (COL_OK, COL_OK_BG, "BLOCKY ACTIVE")
            }
        } else {
            (COL_NA, COL_NA_BG, "BLOCKY OFF")
        };

        let show_blocky_opts = self.draft.mode == DnsMode::Blocky;
        let show_provider_opts = self.draft.mode != DnsMode::SystemDhcp;

        div()
            .flex()
            .flex_col()
            .gap_4()
            .when_some(self.status_banner.clone(), |el, (ok, msg)| {
                el.child(render_inline_banner(
                    ok,
                    msg,
                    "dns-banner-dismiss",
                    cx.listener(|this, _, _window, cx| {
                        this.status_banner = None;
                        cx.notify();
                    }),
                ))
            })
            // Live Status & Quick Controls Card
            .child(
                div()
                    .p_4()
                    .rounded(px(12.0))
                    .bg(rgb(BG_CARD))
                    .border_1()
                    .border_color(rgb(if blocky_on && !filtering_paused {
                        COL_OK
                    } else if filtering_paused {
                        COL_WARN
                    } else {
                        BORDER_SUBTLE
                    }))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_base()
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(rgb(TEXT_PRIMARY))
                                            .child("Live DNS Resolver Status"),
                                    )
                                    .child(render_badge(blk_badge, blk_fg, blk_bg)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(format!(
                                        "Active: {} · Provider: {} · systemd-resolved: {}",
                                        self.live.settings.mode.label(),
                                        self.live.settings.provider.label(),
                                        self.live.active_resolved_dns
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .when(blocky_on, |el| {
                                el.child(
                                    div()
                                        .id("btn-dns-pause-resume")
                                        .px_3()
                                        .py(px(7.0))
                                        .rounded(px(8.0))
                                        .bg(rgb(BG_ELEVATED))
                                        .border_1()
                                        .border_color(rgb(BORDER_SUBTLE))
                                        .cursor_pointer()
                                        .hover(|s| s.bg(rgb(BG_HOVER)))
                                        .text_xs()
                                        .text_color(rgb(TEXT_PRIMARY))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            let act = if filtering_paused {
                                                "blocky-resume"
                                            } else {
                                                "blocky-pause-5m"
                                            };
                                            let lbl = if filtering_paused {
                                                "Resuming Blocky filtering".into()
                                            } else {
                                                "Pausing Blocky filtering for 5m".into()
                                            };
                                            this.run_dns_op(
                                                lbl,
                                                false,
                                                move |eng| eng.execute_action(act, false),
                                                cx,
                                            );
                                        }))
                                        .child(if filtering_paused {
                                            "Resume Filtering"
                                        } else {
                                            "Pause 5m"
                                        }),
                                )
                            })
                            .child(
                                div()
                                    .id("btn-dns-toggle-blocky")
                                    .px_3()
                                    .py(px(7.0))
                                    .rounded(px(8.0))
                                    .bg(rgb(if blocky_on { COL_CRIT_BG } else { ACCENT_BLUE }))
                                    .border_1()
                                    .border_color(rgb(if blocky_on { COL_CRIT } else { ACCENT_BLUE }))
                                    .cursor_pointer()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(if blocky_on { COL_CRIT } else { TEXT_ON_ACCENT }))
                                    .on_click(cx.listener(move |this, _, _window, cx| {
                                        this.quick_toggle_blocky(!blocky_on, cx);
                                    }))
                                    .child(if blocky_on {
                                        "Disable Blocky"
                                    } else {
                                        "Enable Blocky"
                                    }),
                            ),
                    ),
            )
            // 1. DNS Mode selector
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT_PRIMARY))
                            .child("1. DNS Mode (Blocky On / Off)"),
                    )
                    .child(
                        div()
                            .flex()
                            .w_full()
                            .gap_3()
                            .children(DnsMode::ALL.iter().map(|&mode| {
                                let selected = self.draft.mode == mode;
                                div()
                                    .id(SharedString::from(format!("dns-mode-{}", mode.id())))
                                    .flex_1()
                                    .min_w_0()
                                    .p_4()
                                    .rounded(px(12.0))
                                    .bg(rgb(if selected { BG_ELEVATED } else { BG_CARD }))
                                    .border_1()
                                    .border_color(rgb(if selected {
                                        ACCENT_BLUE
                                    } else {
                                        BORDER_SUBTLE
                                    }))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(BG_ELEVATED)))
                                    .on_click(cx.listener(move |this, _, _window, cx| {
                                        this.draft.mode = mode;
                                        cx.notify();
                                    }))
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(rgb(TEXT_PRIMARY))
                                                    .child(mode.label()),
                                            )
                                            .when(selected, |el| {
                                                el.child(render_badge(
                                                    "SELECTED",
                                                    TEXT_ON_ACCENT,
                                                    ACCENT_BLUE,
                                                ))
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(TEXT_MUTED))
                                            .child(mode.description()),
                                    )
                            })),
                    ),
            )
            // 2. DNS Transport Protocol (DoH / DoT)
            .when(show_blocky_opts, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(TEXT_PRIMARY))
                                .child("2. Encrypted DNS Protocol (Upstream Transport)"),
                        )
                        .child(
                            div()
                                .flex()
                                .gap_2()
                                .children(DnsProtocol::ALL.iter().map(|&proto| {
                                    let selected = self.draft.protocol == proto;
                                    div()
                                        .id(SharedString::from(format!("dns-proto-{}", proto.id())))
                                        .px_4()
                                        .py(px(7.0))
                                        .rounded_full()
                                        .cursor_pointer()
                                        .bg(rgb(if selected { ACCENT_BLUE } else { BG_CARD }))
                                        .border_1()
                                        .border_color(rgb(if selected {
                                            ACCENT_BLUE
                                        } else {
                                            BORDER_SUBTLE
                                        }))
                                        .hover(|s| {
                                            s.bg(rgb(if selected { ACCENT_HOVER } else { BG_ELEVATED }))
                                        })
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(if selected {
                                            TEXT_ON_ACCENT
                                        } else {
                                            TEXT_PRIMARY
                                        }))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.draft.protocol = proto;
                                            cx.notify();
                                        }))
                                        .child(proto.label())
                                })),
                        ),
                )
            })
            // 3. DNS Provider selector
            .when(show_provider_opts, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(TEXT_PRIMARY))
                                .child(if show_blocky_opts {
                                    "3. Upstream DNS Provider"
                                } else {
                                    "2. Direct DoT Provider (systemd-resolved)"
                                }),
                        )
                        .children(DnsProvider::ALL.iter().map(|&prov| {
                            let selected = self.draft.provider == prov;
                            div()
                                .id(SharedString::from(format!("dns-prov-{}", prov.id())))
                                .px_4()
                                .py_3()
                                .rounded(px(12.0))
                                .bg(rgb(if selected { BG_ELEVATED } else { BG_CARD }))
                                .border_1()
                                .border_color(rgb(if selected {
                                    ACCENT_BLUE
                                } else {
                                    BORDER_SUBTLE
                                }))
                                .cursor_pointer()
                                .hover(|s| s.bg(rgb(BG_ELEVATED)))
                                .on_click(cx.listener(move |this, _, _window, cx| {
                                    this.draft.provider = prov;
                                    cx.notify();
                                }))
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
                                                .text_sm()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(rgb(TEXT_PRIMARY))
                                                .child(prov.label()),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(rgb(TEXT_MUTED))
                                                .child(prov.description()),
                                        ),
                                )
                                .when(selected, |row| {
                                    row.child(render_badge("SELECTED", TEXT_ON_ACCENT, ACCENT_BLUE))
                                })
                        })),
                )
            })
            // 4. Blocky Filtering Level (HaGeZi lists + Log Privacy)
            .when(show_blocky_opts, |el| {
                let priv_on = self.draft.log_privacy;
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(TEXT_PRIMARY))
                                        .child("4. Filtering Level (HaGeZi Blocklists)"),
                                )
                                .child(
                                    div()
                                        .id("btn-dns-log-privacy")
                                        .px_3()
                                        .py(px(5.0))
                                        .rounded_full()
                                        .cursor_pointer()
                                        .bg(rgb(if priv_on { COL_OK_BG } else { BG_CARD }))
                                        .border_1()
                                        .border_color(rgb(if priv_on { COL_OK } else { BORDER_SUBTLE }))
                                        .text_xs()
                                        .text_color(rgb(if priv_on { COL_OK } else { TEXT_MUTED }))
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.draft.log_privacy = !this.draft.log_privacy;
                                            cx.notify();
                                        }))
                                        .child(if priv_on {
                                            "Hide domains in logs: ON"
                                        } else {
                                            "Hide domains in logs: OFF"
                                        }),
                                ),
                        )
                        .children(FilterLevel::ALL.iter().map(|&lvl| {
                            let selected = self.draft.filter_level == lvl;
                            div()
                                .id(SharedString::from(format!("dns-flt-{}", lvl.id())))
                                .px_4()
                                .py_3()
                                .rounded(px(12.0))
                                .bg(rgb(if selected { BG_ELEVATED } else { BG_CARD }))
                                .border_1()
                                .border_color(rgb(if selected {
                                    ACCENT_BLUE
                                } else {
                                    BORDER_SUBTLE
                                }))
                                .cursor_pointer()
                                .hover(|s| s.bg(rgb(BG_ELEVATED)))
                                .on_click(cx.listener(move |this, _, _window, cx| {
                                    this.draft.filter_level = lvl;
                                    cx.notify();
                                }))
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
                                                .text_sm()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(rgb(TEXT_PRIMARY))
                                                .child(lvl.label()),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(rgb(TEXT_MUTED))
                                                .child(lvl.description()),
                                        ),
                                )
                                .when(selected, |row| {
                                    row.child(render_badge("SELECTED", TEXT_ON_ACCENT, ACCENT_BLUE))
                                })
                        })),
                )
            })
            // Apply / Reset footer action bar
            .child(
                div()
                    .p_4()
                    .rounded(px(12.0))
                    .bg(rgb(BG_SIDEBAR))
                    .border_1()
                    .border_color(rgb(if dirty { ACCENT_BLUE } else { BORDER_SUBTLE }))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(if dirty { TEXT_PRIMARY } else { TEXT_MUTED }))
                            .child(if dirty {
                                "Unsaved DNS changes — click Apply to update Blocky & systemd-resolved in one Polkit prompt."
                            } else {
                                "Configuration matches live system state."
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .when(dirty, |el| {
                                el.child(
                                    div()
                                        .id("btn-dns-reset")
                                        .px_3()
                                        .py(px(7.0))
                                        .rounded(px(8.0))
                                        .bg(rgb(BG_ELEVATED))
                                        .border_1()
                                        .border_color(rgb(BORDER_SUBTLE))
                                        .cursor_pointer()
                                        .hover(|s| s.bg(rgb(BG_HOVER)))
                                        .text_xs()
                                        .text_color(rgb(TEXT_PRIMARY))
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.draft = this.live.settings.clone();
                                            cx.notify();
                                        }))
                                        .child("Reset"),
                                )
                            })
                            .child(
                                div()
                                    .id("btn-dns-apply")
                                    .px_4()
                                    .py(px(7.0))
                                    .rounded(px(8.0))
                                    .bg(rgb(if dirty { ACCENT_BLUE } else { BG_ELEVATED }))
                                    .cursor_pointer()
                                    .hover(|s| {
                                        s.bg(rgb(if dirty { ACCENT_HOVER } else { BG_HOVER }))
                                    })
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(if dirty { TEXT_ON_ACCENT } else { TEXT_MUTED }))
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        if !this.applying {
                                            this.apply_draft(cx);
                                        }
                                    }))
                                    .child(if self.applying {
                                        "Applying..."
                                    } else {
                                        "Apply DNS Configuration (Polkit)"
                                    }),
                            ),
                    ),
            )
    }
}
