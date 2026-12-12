use crate::shell::ToolView;
use crate::theme::*;
use aegis_core::AegisEngine;
use aegis_core::model::ActionOutcome;
use aegis_core::opensnitch_config::{
    self, OpenSnitchAction, OpenSnitchDuration, OpenSnitchFirewallBackend, OpenSnitchLiveState,
    OpenSnitchLogLevel, OpenSnitchRuleSummary, OpenSnitchSettings, ProcMonitorMethod, RuleKind,
};
use gpui::prelude::FluentBuilder;
use gpui::*;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
enum MainTab {
    GeneralSettings,
    SavedRules,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleFilter {
    All,
    Allow,
    Deny,
    System,
}

/// Embeddable GNOME Libadwaita Dark OpenSnitch Outbound Application Firewall view.
/// Lets the user start/stop OpenSnitch, toggle boot startup, launch `opensnitch-ui`,
/// configure general settings (`DefaultAction`, `DefaultDuration`, `eBPF`, `nftables`,
/// `InterceptUnknown`, `QueueBypass`, `EnableChecksums`, `LogLevel`), and review/remove rules.
pub struct OpenSnitchView {
    engine: Arc<AegisEngine>,
    live: OpenSnitchLiveState,
    draft: OpenSnitchSettings,
    tab: MainTab,
    rule_filter: RuleFilter,
    refreshing: bool,
    busy: bool,
    status_banner: Option<(bool, String)>,
    last_refresh_label: String,
    _refresh_task: Task<()>,
}

impl OpenSnitchView {
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self::with_engine(Arc::new(AegisEngine::default()), cx)
    }

    pub fn with_engine(engine: Arc<AegisEngine>, cx: &mut Context<Self>) -> Self {
        let live = engine.opensnitch_state();
        let draft = live.settings.clone();
        let refresh_secs = engine.config.refresh_interval_secs.max(30);
        let last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();

        let bg_engine = Arc::clone(&engine);
        let refresh_task = cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(refresh_secs))
                    .await;
                let eng = Arc::clone(&bg_engine);
                let next_live = cx
                    .background_executor()
                    .spawn(async move { eng.opensnitch_state() })
                    .await;

                let updated = this.update(cx, |view, cx| {
                    let was_clean = view.draft == view.live.settings;
                    view.live = next_live;
                    if was_clean {
                        view.draft = view.live.settings.clone();
                    }
                    view.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                    view.refreshing = false;
                    cx.notify();
                });
                if updated.is_err() {
                    break;
                }
            }
        });

        Self {
            engine,
            live,
            draft,
            tab: MainTab::GeneralSettings,
            rule_filter: RuleFilter::All,
            refreshing: false,
            busy: false,
            status_banner: None,
            last_refresh_label,
            _refresh_task: refresh_task,
        }
    }

    fn has_unsaved_changes(&self) -> bool {
        self.draft != self.live.settings
    }

    fn run_os_op(
        &mut self,
        label: String,
        sync_draft: bool,
        op: impl FnOnce() -> ActionOutcome + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        self.busy = true;
        self.status_banner = Some((true, format!("{label}...")));
        cx.notify();

        let eng = Arc::clone(&self.engine);
        cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            let (outcome, next_live) = cx
                .background_executor()
                .spawn(async move {
                    let out = op();
                    let st = eng.opensnitch_state();
                    (out, st)
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                view.status_banner = Some((outcome.success, outcome.message));
                view.live = next_live;
                if outcome.success && sync_draft {
                    view.draft = view.live.settings.clone();
                }
                view.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                cx.notify();
            });
        })
        .detach();
    }

    fn render_status_card(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (daemon_txt, daemon_fg, daemon_bg) = if self.live.daemon_active {
            ("DAEMON ACTIVE", COL_OK, COL_OK_BG)
        } else {
            ("DAEMON STOPPED", COL_CRIT, COL_CRIT_BG)
        };
        let (ui_txt, ui_fg, ui_bg) = if self.live.ui_running {
            ("UI RUNNING", COL_OK, COL_OK_BG)
        } else {
            ("UI CLOSED", COL_WARN, COL_WARN_BG)
        };
        let (warp_txt, warp_fg, warp_bg) = if self.live.warp_exclusion_ok {
            ("WARP TUNNEL SAFE", COL_OK, COL_OK_BG)
        } else {
            ("NO WARP EXCLUSION", COL_WARN, COL_WARN_BG)
        };

        let target_start = !self.live.daemon_active;
        let toggle_label = if self.live.daemon_active {
            "Disable OpenSnitch"
        } else {
            "Enable OpenSnitch"
        };

        let target_boot = !self.live.enabled_at_boot;
        let boot_label = if self.live.enabled_at_boot {
            "Auto-start: ON"
        } else {
            "Auto-start: OFF"
        };

        div()
            .p_5()
            .rounded(px(12.0))
            .bg(rgb(BG_CARD))
            .border_1()
            .border_color(rgb(BORDER_SUBTLE))
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .min_w_0()
                            .gap_1()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .flex_wrap()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_base()
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(rgb(TEXT_PRIMARY))
                                            .child("OpenSnitch Outbound App Firewall"),
                                    )
                                    .child(render_badge(daemon_txt, daemon_fg, daemon_bg))
                                    .child(render_badge(ui_txt, ui_fg, ui_bg))
                                    .child(render_badge(warp_txt, warp_fg, warp_bg)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(format!(
                                        "{} · Default: {} ({}) · {} · {} · {} saved rule(s)",
                                        self.live.service_unit,
                                        self.live.settings.default_action.label(),
                                        self.live.settings.default_duration.label(),
                                        self.live.settings.proc_monitor_method.label(),
                                        self.live.settings.firewall_backend.label(),
                                        self.live.rules.len()
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .id("os-launch-ui")
                                    .px_3()
                                    .py(px(7.0))
                                    .rounded(px(8.0))
                                    .bg(rgb(BG_ELEVATED))
                                    .border_1()
                                    .border_color(rgb(BORDER_SUBTLE))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(BG_HOVER)))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.run_os_op(
                                            "Launching OpenSnitch UI".into(),
                                            false,
                                            opensnitch_config::launch_opensnitch_ui,
                                            cx,
                                        );
                                    }))
                                    .child("OpenSnitch UI ↗"),
                            )
                            .child(
                                div()
                                    .id("os-boot-toggle")
                                    .px_3()
                                    .py(px(7.0))
                                    .rounded(px(8.0))
                                    .bg(rgb(BG_ELEVATED))
                                    .border_1()
                                    .border_color(rgb(if self.live.enabled_at_boot {
                                        ACCENT_BLUE
                                    } else {
                                        BORDER_SUBTLE
                                    }))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(if self.live.enabled_at_boot {
                                        TEXT_PRIMARY
                                    } else {
                                        TEXT_MUTED
                                    }))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(BG_HOVER)))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if this.busy {
                                            return;
                                        }
                                        let verb = if target_boot { "enable" } else { "disable" };
                                        let label = if target_boot {
                                            "Enabling OpenSnitch at boot via Polkit".into()
                                        } else {
                                            "Disabling OpenSnitch auto-start via Polkit".into()
                                        };
                                        this.run_os_op(
                                            label,
                                            false,
                                            move || {
                                                opensnitch_config::control_opensnitch_service(
                                                    verb, true,
                                                )
                                            },
                                            cx,
                                        );
                                    }))
                                    .child(boot_label),
                            )
                            .child(
                                div()
                                    .id("os-power-toggle")
                                    .px_3()
                                    .py(px(7.0))
                                    .rounded(px(8.0))
                                    .bg(rgb(if target_start {
                                        ACCENT_BLUE
                                    } else {
                                        COL_CRIT_BG
                                    }))
                                    .border_1()
                                    .border_color(rgb(if target_start {
                                        ACCENT_BLUE
                                    } else {
                                        COL_CRIT
                                    }))
                                    .text_xs()
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(rgb(if target_start {
                                        TEXT_ON_ACCENT
                                    } else {
                                        COL_CRIT
                                    }))
                                    .cursor_pointer()
                                    .hover(|s| {
                                        s.bg(rgb(if target_start {
                                            ACCENT_HOVER
                                        } else {
                                            BG_HOVER
                                        }))
                                    })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if this.busy {
                                            return;
                                        }
                                        let verb = if target_start { "start" } else { "stop" };
                                        let label = if target_start {
                                            "Starting OpenSnitch daemon via Polkit".into()
                                        } else {
                                            "Stopping OpenSnitch daemon via Polkit".into()
                                        };
                                        this.run_os_op(
                                            label,
                                            false,
                                            move || {
                                                opensnitch_config::control_opensnitch_service(
                                                    verb, true,
                                                )
                                            },
                                            cx,
                                        );
                                    }))
                                    .child(toggle_label),
                            ),
                    ),
            )
            .when(
                !self.live.warp_exclusion_ok
                    && self.draft.default_action != OpenSnitchAction::Allow,
                |card| {
                    card.child(
                        div()
                            .px_3()
                            .py_2()
                            .rounded(px(8.0))
                            .bg(rgb(COL_WARN_BG))
                            .border_1()
                            .border_color(rgb(COL_WARN))
                            .text_xs()
                            .text_color(rgb(COL_WARN))
                            .child("Warning: `/etc/opensnitchd/system-fw.json` does not appear to exclude the Cloudflare WARP endpoint. Switching to Deny/Reject while WARP is active may block the outer WireGuard tunnel."),
                    )
                },
            )
    }

    fn render_tabs_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tab_btn = |id: &'static str, label: String, target: MainTab, cx: &mut Context<Self>| {
            let active = self.tab == target;
            div()
                .id(id)
                .px_4()
                .py(px(7.0))
                .rounded(px(8.0))
                .bg(rgb(if active { ACCENT_BLUE } else { BG_ELEVATED }))
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(if active { TEXT_ON_ACCENT } else { TEXT_PRIMARY }))
                .cursor_pointer()
                .hover(|s| s.bg(rgb(if active { ACCENT_HOVER } else { BG_HOVER })))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.tab = target;
                    cx.notify();
                }))
                .child(label)
        };

        div()
            .flex()
            .items_center()
            .gap_2()
            .child(tab_btn(
                "os-tab-settings",
                "General Settings".into(),
                MainTab::GeneralSettings,
                cx,
            ))
            .child(tab_btn(
                "os-tab-rules",
                format!("Saved Rules ({})", self.live.rules.len()),
                MainTab::SavedRules,
                cx,
            ))
    }

    fn render_settings_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let dirty = self.has_unsaved_changes();

        div()
            .flex()
            .flex_col()
            .gap_5()
            // 1. Default Action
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
                            .child("1. Default Action (Fallback When No Rule Matches)"),
                    )
                    .child(
                        div()
                            .flex()
                            .w_full()
                            .gap_3()
                            .children(OpenSnitchAction::ALL.iter().copied().map(|act| {
                                let selected = self.draft.default_action == act;
                                div()
                                    .id(SharedString::from(format!(
                                        "os-act-{}",
                                        act.config_value()
                                    )))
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
                                    .hover(|s| s.bg(rgb(BG_HOVER)))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.draft.default_action = act;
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
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(rgb(TEXT_PRIMARY))
                                                    .child(act.label()),
                                            )
                                            .when(selected, |d| {
                                                d.child(render_badge(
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
                                            .child(act.description()),
                                    )
                            })),
                    ),
            )
            // 2. Default Duration + Process Monitor + Firewall Backend
            .child(
                div()
                    .flex()
                    .gap_4()
                    .child(
                        div()
                            .flex_1()
                            .p_4()
                            .rounded(px(12.0))
                            .bg(rgb(BG_CARD))
                            .border_1()
                            .border_color(rgb(BORDER_SUBTLE))
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT_MUTED))
                                    .child("DEFAULT DURATION"),
                            )
                            .children(OpenSnitchDuration::ALL.iter().copied().map(|dur| {
                                let selected = self.draft.default_duration == dur;
                                div()
                                    .id(SharedString::from(format!("os-dur-{}", dur.id())))
                                    .px_3()
                                    .py(px(8.0))
                                    .rounded(px(8.0))
                                    .bg(rgb(if selected { BG_ELEVATED } else { BG_APP }))
                                    .border_1()
                                    .border_color(rgb(if selected {
                                        ACCENT_BLUE
                                    } else {
                                        BORDER_SUBTLE
                                    }))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(BG_HOVER)))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.draft.default_duration = dur;
                                        cx.notify();
                                    }))
                                    .child(dur.label())
                            })),
                    )
                    .child(
                        div()
                            .flex_1()
                            .p_4()
                            .rounded(px(12.0))
                            .bg(rgb(BG_CARD))
                            .border_1()
                            .border_color(rgb(BORDER_SUBTLE))
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT_MUTED))
                                    .child("PROCESS MONITOR METHOD"),
                            )
                            .children(ProcMonitorMethod::ALL.iter().copied().map(|m| {
                                let selected = self.draft.proc_monitor_method == m;
                                div()
                                    .id(SharedString::from(format!("os-mon-{}", m.config_value())))
                                    .px_3()
                                    .py(px(8.0))
                                    .rounded(px(8.0))
                                    .bg(rgb(if selected { BG_ELEVATED } else { BG_APP }))
                                    .border_1()
                                    .border_color(rgb(if selected {
                                        ACCENT_BLUE
                                    } else {
                                        BORDER_SUBTLE
                                    }))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(BG_HOVER)))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.draft.proc_monitor_method = m;
                                        cx.notify();
                                    }))
                                    .child(m.label())
                            })),
                    )
                    .child(
                        div()
                            .flex_1()
                            .p_4()
                            .rounded(px(12.0))
                            .bg(rgb(BG_CARD))
                            .border_1()
                            .border_color(rgb(BORDER_SUBTLE))
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT_MUTED))
                                    .child("PACKET BACKEND & LOG LEVEL"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap_2()
                                    .children(
                                        OpenSnitchFirewallBackend::ALL.iter().copied().map(|fw| {
                                            let selected = self.draft.firewall_backend == fw;
                                            div()
                                                .id(SharedString::from(format!(
                                                    "os-fw-{}",
                                                    fw.config_value()
                                                )))
                                                .flex_1()
                                                .px_2()
                                                .py(px(8.0))
                                                .rounded(px(8.0))
                                                .bg(rgb(if selected {
                                                    BG_ELEVATED
                                                } else {
                                                    BG_APP
                                                }))
                                                .border_1()
                                                .border_color(rgb(if selected {
                                                    ACCENT_BLUE
                                                } else {
                                                    BORDER_SUBTLE
                                                }))
                                                .text_xs()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(rgb(TEXT_PRIMARY))
                                                .cursor_pointer()
                                                .hover(|s| s.bg(rgb(BG_HOVER)))
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.draft.firewall_backend = fw;
                                                    cx.notify();
                                                }))
                                                .child(fw.label())
                                        }),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .gap_1()
                                    .mt_1()
                                    .children(OpenSnitchLogLevel::ALL.iter().copied().map(|lvl| {
                                        let selected = self.draft.log_level == lvl;
                                        div()
                                            .id(SharedString::from(format!("os-log-{}", lvl.id())))
                                            .px_2()
                                            .py(px(4.0))
                                            .rounded(px(6.0))
                                            .bg(rgb(if selected {
                                                ACCENT_BLUE
                                            } else {
                                                BG_APP
                                            }))
                                            .border_1()
                                            .border_color(rgb(if selected {
                                                ACCENT_BLUE
                                            } else {
                                                BORDER_SUBTLE
                                            }))
                                            .text_xs()
                                            .text_color(rgb(if selected {
                                                TEXT_ON_ACCENT
                                            } else {
                                                TEXT_MUTED
                                            }))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.draft.log_level = lvl;
                                                cx.notify();
                                            }))
                                            .child(lvl.label())
                                    })),
                            ),
                    ),
            )
            // 3. Security & Behavior Toggles
            .child(
                div()
                    .p_4()
                    .rounded(px(12.0))
                    .bg(rgb(BG_CARD))
                    .border_1()
                    .border_color(rgb(BORDER_SUBTLE))
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT_PRIMARY))
                            .mb_1()
                            .child("2. Engine & Security Options"),
                    )
                    .child(self.render_toggle_row(
                        "os-toggle-unknown",
                        "Intercept Unknown Processes",
                        "Prompt/apply default action when a connection's originating PID cannot be identified (may catch short-lived kernel/system packets).",
                        self.draft.intercept_unknown,
                        cx.listener(|this, _, _, cx| {
                            this.draft.intercept_unknown = !this.draft.intercept_unknown;
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "os-toggle-queue",
                        "NFQUEUE Overflow Bypass (QueueBypass)",
                        "Allow packets through if the kernel netfilter queue fills up under heavy load so internet does not freeze (Recommended ON).",
                        self.draft.queue_bypass,
                        cx.listener(|this, _, _, cx| {
                            this.draft.queue_bypass = !this.draft.queue_bypass;
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "os-toggle-checksums",
                        "Verify Binary Checksums (EnableChecksums)",
                        "Match rules against executable SHA256 hashes (extra tamper protection; note: system updates will require re-approving updated binaries).",
                        self.draft.enable_checksums,
                        cx.listener(|this, _, _, cx| {
                            this.draft.enable_checksums = !this.draft.enable_checksums;
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "os-toggle-flush",
                        "Flush Existing Connections on Start",
                        "Reset established outbound sockets when OpenSnitch starts so running apps are evaluated against rules immediately.",
                        self.draft.flush_conns_on_start,
                        cx.listener(|this, _, _, cx| {
                            this.draft.flush_conns_on_start = !this.draft.flush_conns_on_start;
                            cx.notify();
                        }),
                    )),
            )
            // 4. Apply / Reset Bar
            .child(
                div()
                    .p_4()
                    .rounded(px(12.0))
                    .bg(rgb(BG_CARD))
                    .border_1()
                    .border_color(rgb(if dirty { ACCENT_BLUE } else { BORDER_SUBTLE }))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(if dirty { TEXT_PRIMARY } else { TEXT_MUTED }))
                            .child(if dirty {
                                "You have unsaved OpenSnitch configuration changes. Applying updates `/etc/opensnitchd/default-config.json` and restarts the daemon in one Polkit prompt."
                            } else {
                                "All OpenSnitch general settings match the live daemon configuration."
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .when(dirty, |row| {
                                row.child(
                                    div()
                                        .id("os-reset-draft")
                                        .px_3()
                                        .py(px(7.0))
                                        .rounded(px(8.0))
                                        .bg(rgb(BG_ELEVATED))
                                        .border_1()
                                        .border_color(rgb(BORDER_SUBTLE))
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(TEXT_PRIMARY))
                                        .cursor_pointer()
                                        .hover(|s| s.bg(rgb(BG_HOVER)))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.draft = this.live.settings.clone();
                                            cx.notify();
                                        }))
                                        .child("Reset"),
                                )
                            })
                            .child(
                                div()
                                    .id("os-apply-settings")
                                    .px_4()
                                    .py(px(7.0))
                                    .rounded(px(8.0))
                                    .bg(rgb(if dirty { ACCENT_BLUE } else { BG_ELEVATED }))
                                    .text_xs()
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(rgb(if dirty {
                                        TEXT_ON_ACCENT
                                    } else {
                                        TEXT_MUTED
                                    }))
                                    .cursor_pointer()
                                    .when(dirty, |b| b.hover(|s| s.bg(rgb(ACCENT_HOVER))))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if this.busy || !this.has_unsaved_changes() {
                                            return;
                                        }
                                        let target = this.draft.clone();
                                        this.run_os_op(
                                            "Applying OpenSnitch configuration via Polkit".into(),
                                            true,
                                            move || {
                                                opensnitch_config::apply_opensnitch_settings(
                                                    &target, true,
                                                )
                                            },
                                            cx,
                                        );
                                    }))
                                    .child("Apply Settings"),
                            ),
                    ),
            )
    }

    fn render_toggle_row(
        &self,
        id: &'static str,
        title: &'static str,
        desc: &'static str,
        enabled: bool,
        on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> impl IntoElement {
        div()
            .id(id)
            .px_3()
            .py(px(10.0))
            .rounded(px(10.0))
            .bg(rgb(BG_APP))
            .border_1()
            .border_color(rgb(BORDER_SUBTLE))
            .flex()
            .items_center()
            .justify_between()
            .gap_4()
            .cursor_pointer()
            .hover(|s| s.bg(rgb(BG_HOVER)))
            .on_click(on_click)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT_PRIMARY))
                            .child(title),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(TEXT_MUTED))
                            .child(desc),
                    ),
            )
            .child(render_badge(
                if enabled { "ON" } else { "OFF" },
                if enabled { TEXT_ON_ACCENT } else { TEXT_MUTED },
                if enabled { ACCENT_BLUE } else { BG_ELEVATED },
            ))
    }

    fn render_rules_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let filtered: Vec<&OpenSnitchRuleSummary> = self
            .live
            .rules
            .iter()
            .filter(|r| match self.rule_filter {
                RuleFilter::All => true,
                RuleFilter::Allow => r.kind == RuleKind::Allow,
                RuleFilter::Deny => r.kind == RuleKind::Deny,
                RuleFilter::System => r.kind == RuleKind::System,
            })
            .collect();

        let chip = |id: &'static str, label: &'static str, f: RuleFilter, cx: &mut Context<Self>| {
            let active = self.rule_filter == f;
            div()
                .id(id)
                .px_3()
                .py(px(4.0))
                .rounded_full()
                .bg(rgb(if active { BG_ELEVATED } else { BG_CARD }))
                .border_1()
                .border_color(rgb(if active { ACCENT_BLUE } else { BORDER_SUBTLE }))
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(if active { TEXT_PRIMARY } else { TEXT_MUTED }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.rule_filter = f;
                    cx.notify();
                }))
                .child(label)
        };

        div()
            .p_4()
            .rounded(px(12.0))
            .bg(rgb(BG_CARD))
            .border_1()
            .border_color(rgb(BORDER_SUBTLE))
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(chip("os-rf-all", "All Rules", RuleFilter::All, cx))
                            .child(chip("os-rf-allow", "Allow", RuleFilter::Allow, cx))
                            .child(chip("os-rf-deny", "Deny", RuleFilter::Deny, cx))
                            .child(chip("os-rf-sys", "System", RuleFilter::System, cx)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(TEXT_MUTED))
                            .child("Stored in `/etc/opensnitchd/rules/` — use OpenSnitch UI for per-rule fine editing"),
                    ),
            )
            .when(filtered.is_empty(), |d| {
                d.child(
                    div()
                        .py_4()
                        .text_xs()
                        .text_color(rgb(TEXT_MUTED))
                        .child("No OpenSnitch rules match the selected filter."),
                )
            })
            .children(filtered.into_iter().map(|rule| {
                let fname = rule.filename.clone();
                let (badge_txt, badge_fg, badge_bg) = match rule.kind {
                    RuleKind::Allow => ("ALLOW", COL_OK, COL_OK_BG),
                    RuleKind::Deny => ("DENY", COL_CRIT, COL_CRIT_BG),
                    RuleKind::System => ("SYSTEM", ACCENT_BLUE, BG_ELEVATED),
                };
                div()
                    .px_3()
                    .py(px(9.0))
                    .rounded(px(10.0))
                    .bg(rgb(BG_APP))
                    .border_1()
                    .border_color(rgb(BORDER_SUBTLE))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(render_badge(badge_txt, badge_fg, badge_bg))
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(TEXT_PRIMARY))
                                            .child(rule.display_name.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(rule.filename.clone()),
                            ),
                    )
                    .when(rule.kind != RuleKind::System, |row| {
                        row.child(
                            div()
                                .id(SharedString::from(format!("os-del-{}", rule.filename)))
                                .px_3()
                                .py(px(5.0))
                                .rounded(px(8.0))
                                .bg(rgb(COL_CRIT_BG))
                                .border_1()
                                .border_color(rgb(COL_CRIT))
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(COL_CRIT))
                                .cursor_pointer()
                                .hover(|s| s.bg(rgb(BG_HOVER)))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if this.busy {
                                        return;
                                    }
                                    let f = fname.clone();
                                    this.run_os_op(
                                        format!("Deleting OpenSnitch rule {f} via Polkit"),
                                        false,
                                        move || opensnitch_config::delete_opensnitch_rule(&f, true),
                                        cx,
                                    );
                                }))
                                .child("Delete"),
                        )
                    })
            }))
    }
}

impl ToolView for OpenSnitchView {
    fn tool_title(&self) -> String {
        "OpenSnitch Outbound App Firewall".into()
    }

    fn tool_subtitle(&self) -> String {
        let state = if self.live.daemon_active {
            "Active"
        } else {
            "Stopped"
        };
        format!(
            "{} ({state}) · Default: {} · {} · {} rule(s)",
            self.live.service_unit,
            self.live.settings.default_action.label(),
            self.live.settings.proc_monitor_method.label(),
            self.live.rules.len()
        )
    }

    fn last_refresh_label(&self) -> String {
        self.last_refresh_label.clone()
    }

    fn is_refreshing(&self) -> bool {
        self.refreshing || self.busy
    }

    fn trigger_refresh(&mut self, cx: &mut Context<Self>) {
        if self.refreshing {
            return;
        }
        self.refreshing = true;
        cx.notify();

        let eng = Arc::clone(&self.engine);
        cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            let next_live = cx
                .background_executor()
                .spawn(async move { eng.opensnitch_state() })
                .await;
            let _ = this.update(cx, |view, cx| {
                let was_clean = view.draft == view.live.settings;
                view.live = next_live;
                if was_clean {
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

impl Render for OpenSnitchView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .gap_5()
            .w_full()
            .when_some(self.status_banner.clone(), |d, (ok, msg)| {
                d.child(render_inline_banner(
                    ok,
                    msg,
                    "dismiss-os-banner",
                    cx.listener(|this, _, _, cx| {
                        this.status_banner = None;
                        cx.notify();
                    }),
                ))
            })
            .child(self.render_status_card(cx))
            .child(self.render_tabs_bar(cx))
            .child(match self.tab {
                MainTab::GeneralSettings => self.render_settings_tab(cx).into_any_element(),
                MainTab::SavedRules => self.render_rules_tab(cx).into_any_element(),
            })
    }
}
