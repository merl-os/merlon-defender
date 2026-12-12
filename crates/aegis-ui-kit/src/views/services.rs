use crate::shell::ToolView;
use crate::theme::*;
use aegis_core::AegisEngine;
use aegis_core::services::{
    self, ServiceAction, ServiceInfo, ServiceScope, ServiceSummary, ServicesReport,
};
use gpui::prelude::FluentBuilder;
use gpui::*;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ServiceScopeFilter {
    All,
    System,
    User,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ServiceStateFilter {
    Active,
    BootEnabled,
    Security,
    Failed,
    Disabled,
    All,
}

/// Embeddable Windows `services.msc`-style systemd Services & Boot Daemons manager.
/// Can be embedded inside a Control Panel or launched standalone via `aegis-services`.
pub struct ServicesView {
    engine: Arc<AegisEngine>,
    report: ServicesReport,
    scope_filter: ServiceScopeFilter,
    state_filter: ServiceStateFilter,
    refreshing: bool,
    status_banner: Option<(bool, String)>,
    last_refresh_label: String,
    _refresh_task: Task<()>,
}

impl ServicesView {
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self::with_engine(Arc::new(AegisEngine::default()), cx)
    }

    pub fn with_engine(engine: Arc<AegisEngine>, cx: &mut Context<Self>) -> Self {
        let report = engine.list_services();
        let refresh_secs = engine.config.refresh_interval_secs.max(30);
        let last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();

        let bg_engine = Arc::clone(&engine);
        let refresh_task = cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(refresh_secs))
                    .await;
                let eng = Arc::clone(&bg_engine);
                let svcs = cx
                    .background_executor()
                    .spawn(async move { eng.list_services() })
                    .await;

                let updated = this.update(cx, |view, cx| {
                    view.report = svcs;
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
            report,
            scope_filter: ServiceScopeFilter::All,
            state_filter: ServiceStateFilter::Active,
            refreshing: false,
            status_banner: None,
            last_refresh_label,
            _refresh_task: refresh_task,
        }
    }

    pub fn summary(&self) -> &ServiceSummary {
        &self.report.summary
    }

    fn run_service_op(
        &mut self,
        unit: String,
        scope: ServiceScope,
        action: ServiceAction,
        cx: &mut Context<Self>,
    ) {
        self.status_banner = Some((true, format!("{} {}...", action.label(), unit)));
        cx.notify();

        let eng = Arc::clone(&self.engine);
        cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            let (outcome, svcs) = cx
                .background_executor()
                .spawn(async move {
                    let out = services::control_service(&unit, scope, action, true);
                    let sv = eng.list_services();
                    (out, sv)
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.status_banner = Some((outcome.success, outcome.message));
                view.report = svcs;
                view.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                cx.notify();
            });
        })
        .detach();
    }
}

impl ToolView for ServicesView {
    fn tool_title(&self) -> String {
        "Services & Boot Daemons".into()
    }

    fn tool_subtitle(&self) -> String {
        format!(
            "systemd System & User services · {} active · {} start at boot",
            self.report.summary.active_count, self.report.summary.boot_enabled_count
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
            let svcs = cx
                .background_executor()
                .spawn(async move { eng.list_services() })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.report = svcs;
                view.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                view.refreshing = false;
                cx.notify();
            });
        })
        .detach();
    }
}

impl Render for ServicesView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let sum = &self.report.summary;
        let scope_filters = [
            (ServiceScopeFilter::All, format!("All ({})", sum.total)),
            (
                ServiceScopeFilter::System,
                format!("System ({})", sum.system_count),
            ),
            (
                ServiceScopeFilter::User,
                format!("User ({})", sum.user_count),
            ),
        ];
        let state_filters = [
            (
                ServiceStateFilter::Active,
                format!("Active ({})", sum.active_count),
            ),
            (
                ServiceStateFilter::BootEnabled,
                format!("Starts at Boot ({})", sum.boot_enabled_count),
            ),
            (ServiceStateFilter::Security, "Security & Net".to_string()),
            (
                ServiceStateFilter::Failed,
                format!("Failed ({})", sum.failed_count),
            ),
            (
                ServiceStateFilter::Disabled,
                "Disabled / Masked".to_string(),
            ),
            (ServiceStateFilter::All, "Show All".to_string()),
        ];

        let filtered: Vec<ServiceInfo> = self
            .report
            .services
            .iter()
            .filter(|s| match self.scope_filter {
                ServiceScopeFilter::All => true,
                ServiceScopeFilter::System => s.scope == ServiceScope::System,
                ServiceScopeFilter::User => s.scope == ServiceScope::User,
            })
            .filter(|s| match self.state_filter {
                ServiceStateFilter::Active => s.active_state == "active",
                ServiceStateFilter::BootEnabled => s.starts_on_boot,
                ServiceStateFilter::Security => s.is_security_service,
                ServiceStateFilter::Failed => s.active_state == "failed",
                ServiceStateFilter::Disabled => {
                    s.unit_file_state == "disabled" || s.unit_file_state == "masked"
                }
                ServiceStateFilter::All => true,
            })
            .cloned()
            .collect();

        div()
            .flex()
            .flex_col()
            .gap_3()
            .when_some(self.status_banner.clone(), |el, (ok, msg)| {
                el.child(render_inline_banner(
                    ok,
                    msg,
                    "svc-banner-dismiss",
                    cx.listener(|this, _, _window, cx| {
                        this.status_banner = None;
                        cx.notify();
                    }),
                ))
            })
            // Summary tiles
            .child(
                div()
                    .flex()
                    .gap_3()
                    .child(render_stat_tile(
                        "ACTIVE DAEMONS",
                        sum.active_count.to_string(),
                        COL_OK,
                        BORDER_SUBTLE,
                    ))
                    .child(render_stat_tile(
                        "STARTS AT BOOT",
                        sum.boot_enabled_count.to_string(),
                        ACCENT_BLUE,
                        BORDER_SUBTLE,
                    ))
                    .child(render_stat_tile(
                        "FAILED SERVICES",
                        sum.failed_count.to_string(),
                        if sum.failed_count > 0 {
                            COL_CRIT
                        } else {
                            TEXT_PRIMARY
                        },
                        if sum.failed_count > 0 {
                            COL_CRIT
                        } else {
                            BORDER_SUBTLE
                        },
                    ))
                    .child(render_stat_tile(
                        "SYSTEM / USER",
                        format!("{} / {}", sum.system_count, sum.user_count),
                        TEXT_PRIMARY,
                        BORDER_SUBTLE,
                    )),
            )
            // Filters
            .child(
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
                                    .flex()
                                    .gap_2()
                                    .children(scope_filters.into_iter().map(|(sf, label)| {
                                        let active = self.scope_filter == sf;
                                        div()
                                            .id(SharedString::from(format!("svc-scope-{label}")))
                                            .px_3()
                                            .py(px(5.0))
                                            .rounded_full()
                                            .cursor_pointer()
                                            .bg(rgb(if active { ACCENT_BLUE } else { BG_CARD }))
                                            .border_1()
                                            .border_color(rgb(if active {
                                                ACCENT_BLUE
                                            } else {
                                                BORDER_SUBTLE
                                            }))
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(if active {
                                                TEXT_ON_ACCENT
                                            } else {
                                                TEXT_PRIMARY
                                            }))
                                            .on_click(cx.listener(move |this, _, _window, cx| {
                                                this.scope_filter = sf;
                                                cx.notify();
                                            }))
                                            .child(label)
                                    })),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(format!(
                                        "Showing {} service(s) · System changes use Polkit",
                                        filtered.len()
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .children(state_filters.into_iter().map(|(stf, label)| {
                                let active = self.state_filter == stf;
                                div()
                                    .id(SharedString::from(format!("svc-state-{label}")))
                                    .px_3()
                                    .py(px(4.0))
                                    .rounded_full()
                                    .cursor_pointer()
                                    .bg(rgb(if active { BG_ELEVATED } else { BG_CARD }))
                                    .border_1()
                                    .border_color(rgb(if active {
                                        ACCENT_BLUE
                                    } else {
                                        BORDER_SUBTLE
                                    }))
                                    .text_xs()
                                    .font_weight(if active {
                                        FontWeight::SEMIBOLD
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .text_color(rgb(if active {
                                        TEXT_PRIMARY
                                    } else {
                                        TEXT_MUTED
                                    }))
                                    .on_click(cx.listener(move |this, _, _window, cx| {
                                        this.state_filter = stf;
                                        cx.notify();
                                    }))
                                    .child(label)
                            })),
                    ),
            )
            .when(filtered.is_empty(), |el| {
                el.child(
                    div()
                        .p_5()
                        .rounded(px(8.0))
                        .bg(rgb(BG_CARD))
                        .text_sm()
                        .text_color(rgb(TEXT_MUTED))
                        .child("No systemd services match this filter."),
                )
            })
            .children(filtered.into_iter().map(|svc| {
                let unit = svc.unit.clone();
                let scope = svc.scope;
                let is_active = svc.active_state == "active";
                let is_failed = svc.active_state == "failed";
                let is_masked = svc.unit_file_state == "masked";
                let can_disable_boot =
                    svc.unit_file_state == "enabled" || svc.unit_file_state == "enabled-runtime";
                let can_enable_boot = svc.unit_file_state == "disabled";

                let (st_fg, st_bg, st_label) = if is_failed {
                    (COL_CRIT, COL_CRIT_BG, "FAILED".to_string())
                } else if is_active && svc.sub_state == "running" {
                    (COL_OK, COL_OK_BG, "RUNNING".to_string())
                } else if is_active {
                    (ACCENT_BLUE, BG_ELEVATED, svc.sub_state.to_uppercase())
                } else {
                    (COL_NA, COL_NA_BG, "STOPPED".to_string())
                };

                let (boot_fg, boot_bg, boot_label) = if svc.starts_on_boot {
                    if svc.unit_file_state == "generated" {
                        (ACCENT_BLUE, BG_ELEVATED, "BOOT: QUADLET".to_string())
                    } else {
                        (ACCENT_BLUE, BG_ELEVATED, "BOOT: ENABLED".to_string())
                    }
                } else if is_masked {
                    (COL_CRIT, COL_CRIT_BG, "MASKED".to_string())
                } else if svc.unit_file_state == "disabled" {
                    (COL_NA, COL_NA_BG, "MANUAL / DISABLED".to_string())
                } else {
                    (COL_NA, COL_NA_BG, svc.unit_file_state.to_uppercase())
                };

                let scope_tag = format!("{}-{}", scope.label(), unit);

                div()
                    .px_4()
                    .py_3()
                    .rounded(px(12.0))
                    .bg(rgb(BG_CARD))
                    .border_1()
                    .border_color(rgb(if is_failed {
                        COL_CRIT
                    } else if svc.is_security_service && is_active {
                        COL_OK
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
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(TEXT_PRIMARY))
                                            .child(svc.unit.clone()),
                                    )
                                    .child(render_badge(&st_label, st_fg, st_bg))
                                    .child(render_badge(&boot_label, boot_fg, boot_bg))
                                    .child(render_badge(scope.label(), TEXT_MUTED, BG_ELEVATED)),
                            )
                            .when(!svc.description.is_empty(), |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(TEXT_MUTED))
                                        .child(svc.description.clone()),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .when(is_active, |el| {
                                let u_rst = unit.clone();
                                let u_stp = unit.clone();
                                let id_rst = format!("btn-svc-rst-{scope_tag}");
                                let id_stp = format!("btn-svc-stp-{scope_tag}");
                                el.child(
                                    div()
                                        .id(SharedString::from(id_rst))
                                        .px_2()
                                        .py(px(5.0))
                                        .rounded(px(5.0))
                                        .bg(rgb(BG_ELEVATED))
                                        .border_1()
                                        .border_color(rgb(BORDER_SUBTLE))
                                        .cursor_pointer()
                                        .hover(|s| s.border_color(rgb(ACCENT_BLUE)))
                                        .text_xs()
                                        .text_color(rgb(TEXT_PRIMARY))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.run_service_op(
                                                u_rst.clone(),
                                                scope,
                                                ServiceAction::Restart,
                                                cx,
                                            );
                                        }))
                                        .child("Restart"),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(id_stp))
                                        .px_2()
                                        .py(px(5.0))
                                        .rounded(px(5.0))
                                        .bg(rgb(COL_CRIT_BG))
                                        .border_1()
                                        .border_color(rgb(COL_CRIT))
                                        .cursor_pointer()
                                        .text_xs()
                                        .text_color(rgb(COL_CRIT))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.run_service_op(
                                                u_stp.clone(),
                                                scope,
                                                ServiceAction::Stop,
                                                cx,
                                            );
                                        }))
                                        .child("Stop"),
                                )
                            })
                            .when(!is_active && !is_masked, |el| {
                                let u_str = unit.clone();
                                let id_str = format!("btn-svc-str-{scope_tag}");
                                el.child(
                                    div()
                                        .id(SharedString::from(id_str))
                                        .px_2()
                                        .py(px(5.0))
                                        .rounded(px(5.0))
                                        .bg(rgb(COL_OK_BG))
                                        .border_1()
                                        .border_color(rgb(COL_OK))
                                        .cursor_pointer()
                                        .text_xs()
                                        .text_color(rgb(COL_OK))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.run_service_op(
                                                u_str.clone(),
                                                scope,
                                                ServiceAction::Start,
                                                cx,
                                            );
                                        }))
                                        .child("Start"),
                                )
                            })
                            .when(can_disable_boot, |el| {
                                let u_dis = unit.clone();
                                let id_dis = format!("btn-svc-dis-{scope_tag}");
                                el.child(
                                    div()
                                        .id(SharedString::from(id_dis))
                                        .px_2()
                                        .py(px(5.0))
                                        .rounded(px(5.0))
                                        .bg(rgb(BG_ELEVATED))
                                        .border_1()
                                        .border_color(rgb(BORDER_SUBTLE))
                                        .cursor_pointer()
                                        .hover(|s| s.border_color(rgb(COL_WARN)))
                                        .text_xs()
                                        .text_color(rgb(TEXT_MUTED))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.run_service_op(
                                                u_dis.clone(),
                                                scope,
                                                ServiceAction::Disable,
                                                cx,
                                            );
                                        }))
                                        .child("Disable Boot"),
                                )
                            })
                            .when(can_enable_boot, |el| {
                                let u_en = unit.clone();
                                let id_en = format!("btn-svc-en-{scope_tag}");
                                el.child(
                                    div()
                                        .id(SharedString::from(id_en))
                                        .px_3()
                                        .py(px(5.0))
                                        .rounded(px(8.0))
                                        .bg(rgb(ACCENT_BLUE))
                                        .cursor_pointer()
                                        .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(TEXT_ON_ACCENT))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.run_service_op(
                                                u_en.clone(),
                                                scope,
                                                ServiceAction::Enable,
                                                cx,
                                            );
                                        }))
                                        .child("Enable Boot"),
                                )
                            }),
                    )
            }))
    }
}
