use aegis_core::AegisEngine;
use aegis_core::model::{
    ActionSpec, ActivityEvent, ActivitySource, ProvisionStatus, ProvisionStep, Severity,
    ShieldReport, SystemSnapshot,
};
use aegis_core::report;
use aegis_ui_kit::theme::*;
use aegis_ui_kit::{
    DnsView, EdrView, FirmwareView, OpenSnitchView, ServicesView, ToolView, VaultsView, VpnView,
};
use gpui::prelude::FluentBuilder;
use gpui::*;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, PartialEq, Eq)]
enum NavTab {
    Overview,
    Shield(String),
    Activity,
    Dns,
    Vpn,
    OpenSnitch,
    Edr,
    Vaults,
    Services,
    Firmware,
    Provision,
}

impl NavTab {
    fn from_page_arg(s: &str) -> Self {
        match s.trim().to_lowercase().as_str() {
            "activity" | "live" => NavTab::Activity,
            "dns" | "blocky" => NavTab::Dns,
            "vpn" | "warp" => NavTab::Vpn,
            "opensnitch" | "firewall" => NavTab::OpenSnitch,
            "edr" | "threats" | "monitor" => NavTab::Edr,
            "vaults" | "vault" | "bovedas" => NavTab::Vaults,
            "services" | "daemons" => NavTab::Services,
            "firmware" | "bios" => NavTab::Firmware,
            "plan" | "provision" => NavTab::Provision,
            _ => NavTab::Overview,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActivityFilter {
    All,
    Edr,
    Blocky,
    OpenSnitch,
    Vault,
}

/// Unified Aegis Security & Control Center (GPUI):
/// Embeds Overview, 6 Shields, Live Activity, DNS & Blocky, VPN & Exceptions,
/// OpenSnitch Firewall, Vaults & Flatpaks, Services & Daemons, BIOS & Firmware,
/// and Provisioning Plan inside a single window.
struct AegisSecurityApp {
    engine: Arc<AegisEngine>,
    active_tab: NavTab,
    activity_filter: ActivityFilter,
    snapshot: SystemSnapshot,
    activity: Vec<ActivityEvent>,
    provision_steps: Vec<ProvisionStep>,
    dns_view: Option<Entity<DnsView>>,
    vpn_view: Option<Entity<VpnView>>,
    opensnitch_view: Option<Entity<OpenSnitchView>>,
    edr_view: Option<Entity<EdrView>>,
    vaults_view: Option<Entity<VaultsView>>,
    services_view: Option<Entity<ServicesView>>,
    firmware_view: Option<Entity<FirmwareView>>,
    refreshing: bool,
    minimized: bool,
    status_banner: Option<(bool, String)>,
    last_refresh_label: String,
    _refresh_task: Task<()>,
}

impl AegisSecurityApp {
    fn new(initial_tab: NavTab, cx: &mut Context<Self>) -> Self {
        let engine = Arc::new(AegisEngine::default());
        let snapshot = engine.inspect();
        let activity = engine.collect_activity(50);
        let provision_steps = engine.provision_plan(&snapshot);
        let refresh_secs = engine.config.refresh_interval_secs.max(30);
        let last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();

        let bg_engine = Arc::clone(&engine);
        let refresh_task = cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(refresh_secs))
                    .await;

                // Skip heavy overview polling while the user is on an embedded view tab
                let should_poll = match this.read_with(cx, |app, _| {
                    matches!(
                        app.active_tab,
                        NavTab::Overview
                            | NavTab::Shield(_)
                            | NavTab::Activity
                            | NavTab::Provision
                    )
                }) {
                    Ok(v) => v,
                    Err(_) => break,
                };
                if !should_poll {
                    continue;
                }

                let eng = Arc::clone(&bg_engine);
                let (snap, act, plan) = cx
                    .background_executor()
                    .spawn(async move {
                        let s = eng.inspect();
                        let a = eng.collect_activity(50);
                        let p = eng.provision_plan(&s);
                        (s, a, p)
                    })
                    .await;

                let updated = this.update(cx, |app, cx| {
                    app.snapshot = snap;
                    app.activity = act;
                    app.provision_steps = plan;
                    app.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                    app.refreshing = false;
                    cx.notify();
                });
                if updated.is_err() {
                    break;
                }
            }
        });

        let mut app = Self {
            engine,
            active_tab: initial_tab.clone(),
            activity_filter: ActivityFilter::All,
            snapshot,
            activity,
            provision_steps,
            dns_view: None,
            vpn_view: None,
            opensnitch_view: None,
            edr_view: None,
            vaults_view: None,
            services_view: None,
            firmware_view: None,
            refreshing: false,
            minimized: false,
            status_banner: None,
            last_refresh_label,
            _refresh_task: refresh_task,
        };
        app.ensure_embedded_view(&initial_tab, cx);
        app
    }

    fn navigate_to(&mut self, tab: NavTab, cx: &mut Context<Self>) {
        self.ensure_embedded_view(&tab, cx);
        self.active_tab = tab;
        cx.notify();
    }

    fn ensure_embedded_view(&mut self, tab: &NavTab, cx: &mut Context<Self>) {
        let eng = Arc::clone(&self.engine);
        match tab {
            NavTab::Dns if self.dns_view.is_none() => {
                self.dns_view = Some(cx.new(|_| DnsView::with_engine(eng)));
            }
            NavTab::Vpn if self.vpn_view.is_none() => {
                self.vpn_view = Some(cx.new(|cx| VpnView::with_engine(eng, cx)));
            }
            NavTab::OpenSnitch if self.opensnitch_view.is_none() => {
                self.opensnitch_view = Some(cx.new(|cx| OpenSnitchView::with_engine(eng, cx)));
            }
            NavTab::Edr if self.edr_view.is_none() => {
                self.edr_view = Some(cx.new(|cx| EdrView::with_engine(eng, cx)));
            }
            NavTab::Vaults if self.vaults_view.is_none() => {
                self.vaults_view = Some(cx.new(|cx| VaultsView::with_engine(eng, cx)));
            }
            NavTab::Services if self.services_view.is_none() => {
                self.services_view = Some(cx.new(|cx| ServicesView::with_engine(eng, cx)));
            }
            NavTab::Firmware if self.firmware_view.is_none() => {
                self.firmware_view = Some(cx.new(|_| FirmwareView::with_engine(eng)));
            }
            _ => {}
        }
    }

    fn trigger_refresh(&mut self, cx: &mut Context<Self>) {
        match &self.active_tab {
            NavTab::Dns => {
                if let Some(ref v) = self.dns_view {
                    v.update(cx, |view, cx| view.trigger_refresh(cx));
                }
            }
            NavTab::Vpn => {
                if let Some(ref v) = self.vpn_view {
                    v.update(cx, |view, cx| view.trigger_refresh(cx));
                }
            }
            NavTab::OpenSnitch => {
                if let Some(ref v) = self.opensnitch_view {
                    v.update(cx, |view, cx| view.trigger_refresh(cx));
                }
            }
            NavTab::Edr => {
                if let Some(ref v) = self.edr_view {
                    v.update(cx, |view, cx| view.trigger_refresh(cx));
                }
            }
            NavTab::Vaults => {
                if let Some(ref v) = self.vaults_view {
                    v.update(cx, |view, cx| view.trigger_refresh(cx));
                }
            }
            NavTab::Services => {
                if let Some(ref v) = self.services_view {
                    v.update(cx, |view, cx| view.trigger_refresh(cx));
                }
            }
            NavTab::Firmware => {
                if let Some(ref v) = self.firmware_view {
                    v.update(cx, |view, cx| view.trigger_refresh(cx));
                }
            }
            _ => {}
        }
        if self.refreshing {
            return;
        }
        self.refreshing = true;
        cx.notify();

        let eng = Arc::clone(&self.engine);
        cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            let (snap, act, plan) = cx
                .background_executor()
                .spawn(async move {
                    let s = eng.inspect();
                    let a = eng.collect_activity(50);
                    let p = eng.provision_plan(&s);
                    (s, a, p)
                })
                .await;

            let _ = this.update(cx, |app, cx| {
                app.snapshot = snap;
                app.activity = act;
                app.provision_steps = plan;
                app.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                app.refreshing = false;
                cx.notify();
            });
        })
        .detach();
    }

    fn trigger_action(&mut self, action_id: String, cx: &mut Context<Self>) {
        self.status_banner = Some((true, format!("Running action `{action_id}`...")));
        cx.notify();

        let eng = Arc::clone(&self.engine);
        cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            let (outcome, snap, act, plan) = cx
                .background_executor()
                .spawn(async move {
                    let out = eng.execute_action(&action_id, true);
                    let s = eng.inspect();
                    let a = eng.collect_activity(50);
                    let p = eng.provision_plan(&s);
                    (out, s, a, p)
                })
                .await;

            let _ = this.update(cx, |app, cx| {
                app.status_banner = Some((outcome.success, outcome.message));
                app.snapshot = snap;
                app.activity = act;
                app.provision_steps = plan;
                app.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                cx.notify();
            });
        })
        .detach();
    }

    fn export_report(&mut self, as_json: bool, cx: &mut Context<Self>) {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        let dir = {
            let dl = PathBuf::from(&home).join("Descargas");
            let dl_en = PathBuf::from(&home).join("Downloads");
            if dl.is_dir() {
                dl
            } else if dl_en.is_dir() {
                dl_en
            } else {
                PathBuf::from(&home)
            }
        };
        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let ext = if as_json { "json" } else { "md" };
        let path = dir.join(format!("aegis-report-{stamp}.{ext}"));

        let content = if as_json {
            serde_json::to_string_pretty(&self.snapshot).unwrap_or_default()
        } else {
            let bios = self.engine.inspect_bios();
            report::to_markdown(&self.snapshot, Some(&bios))
        };

        match std::fs::write(&path, content) {
            Ok(()) => {
                self.status_banner = Some((true, format!("Report exported to {}", path.display())));
            }
            Err(e) => {
                self.status_banner = Some((false, format!("Failed exporting report: {e}")));
            }
        }
        cx.notify();
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let overview_active = self.active_tab == NavTab::Overview;
        let activity_active = self.active_tab == NavTab::Activity;
        let provision_active = self.active_tab == NavTab::Provision;
        let (overall_fg, _) = severity_colors(self.snapshot.overall_status);

        div()
            .w(px(250.0))
            .h_full()
            .flex_shrink_0()
            .flex()
            .flex_col()
            .bg(rgb(BG_SIDEBAR))
            .border_r_1()
            .border_color(rgb(BORDER_SUBTLE))
            .p_3()
            .gap_1()
            // Brand header
            .child(
                div()
                    .flex()
                    .flex_col()
                    .px_2()
                    .py_2()
                    .mb_2()
                    .border_b_1()
                    .border_color(rgb(BORDER_SUBTLE))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_base()
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .child("AEGIS SECURITY"),
                            )
                            .child(render_badge(
                                &format!("{}/100", self.snapshot.overall_score),
                                overall_fg,
                                BG_CARD,
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(TEXT_MUTED))
                            .mt_1()
                            .child(format!(
                                "{} · {}",
                                self.snapshot.platform.hostname, self.snapshot.platform.kernel
                            )),
                    ),
            )
            // GENERAL
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(TEXT_MUTED))
                    .px_2()
                    .mt_1()
                    .mb_1()
                    .child("GENERAL"),
            )
            .child(self.sidebar_button(
                "nav-overview",
                "Overview",
                Some(overall_fg),
                overview_active || matches!(self.active_tab, NavTab::Shield(_)),
                NavTab::Overview,
                cx,
            ))
            .child(self.sidebar_button(
                "nav-activity",
                "Live Activity",
                Some(ACCENT_BLUE),
                activity_active,
                NavTab::Activity,
                cx,
            ))
            // NETWORK & PRIVACY
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(TEXT_MUTED))
                    .px_2()
                    .mt_3()
                    .mb_1()
                    .child("NETWORK & PRIVACY"),
            )
            .child(self.sidebar_button(
                "nav-dns",
                "DNS & Blocky",
                Some(COL_OK),
                self.active_tab == NavTab::Dns,
                NavTab::Dns,
                cx,
            ))
            .child(self.sidebar_button(
                "nav-vpn",
                "VPN & Exceptions",
                Some(ACCENT_BLUE),
                self.active_tab == NavTab::Vpn,
                NavTab::Vpn,
                cx,
            ))
            .child(self.sidebar_button(
                "nav-opensnitch",
                "OpenSnitch Firewall",
                Some(COL_WARN),
                self.active_tab == NavTab::OpenSnitch,
                NavTab::OpenSnitch,
                cx,
            ))
            // PROTECTION & SYSTEM
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(TEXT_MUTED))
                    .px_2()
                    .mt_3()
                    .mb_1()
                    .child("PROTECTION & SYSTEM"),
            )
            .child(self.sidebar_button(
                "nav-edr",
                "EDR & Threats",
                Some(COL_CRIT),
                self.active_tab == NavTab::Edr,
                NavTab::Edr,
                cx,
            ))
            .child(self.sidebar_button(
                "nav-vaults",
                "Vaults & Flatpaks",
                Some(COL_OK),
                self.active_tab == NavTab::Vaults,
                NavTab::Vaults,
                cx,
            ))
            .child(self.sidebar_button(
                "nav-services",
                "Services & Daemons",
                Some(ACCENT_BLUE),
                self.active_tab == NavTab::Services,
                NavTab::Services,
                cx,
            ))
            .child(self.sidebar_button(
                "nav-firmware",
                "BIOS & Firmware",
                Some(TEXT_MUTED),
                self.active_tab == NavTab::Firmware,
                NavTab::Firmware,
                cx,
            ))
            .child(self.sidebar_button(
                "nav-provision",
                "Provision Plan (v2)",
                Some(TEXT_MUTED),
                provision_active,
                NavTab::Provision,
                cx,
            ))
            .child(div().flex_1())
            .child(
                div()
                    .px_2()
                    .py_2()
                    .border_t_1()
                    .border_color(rgb(BORDER_SUBTLE))
                    .text_xs()
                    .text_color(rgb(TEXT_MUTED))
                    .child(format!("Auto-refresh · {}", self.last_refresh_label)),
            )
    }

    fn sidebar_button(
        &self,
        elem_id: impl Into<ElementId>,
        label: &str,
        dot_color: Option<u32>,
        active: bool,
        target: NavTab,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        div()
            .id(elem_id)
            .flex()
            .items_center()
            .gap_2()
            .px_3()
            .py(px(8.0))
            .rounded(px(8.0))
            .cursor_pointer()
            .bg(if active { rgb(BG_ELEVATED) } else { rgb(BG_SIDEBAR) })
            .hover(|s| s.bg(rgb(if active { BG_ELEVATED } else { BG_CARD })))
            .on_click(cx.listener(move |this, _, _window, cx| {
                this.ensure_embedded_view(&target, cx);
                this.active_tab = target.clone();
                cx.notify();
            }))
            .when_some(dot_color, |el, col| {
                el.child(div().w(px(8.0)).h(px(8.0)).rounded_full().bg(rgb(col)))
            })
            .child(
                div()
                    .text_sm()
                    .font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    })
                    .text_color(rgb(if active { TEXT_PRIMARY } else { TEXT_MUTED }))
                    .child(label.to_string()),
            )
    }

    fn render_action_button(&self, action: &ActionSpec, cx: &mut Context<Self>) -> Stateful<Div> {
        let action_id = action.id.clone();
        let label = if action.requires_root {
            format!("{} (Polkit)", action.label)
        } else {
            action.label.clone()
        };
        div()
            .id(SharedString::from(format!("act-{}", action.id)))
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
            .on_click(cx.listener(move |this, _, _window, cx| {
                this.trigger_action(action_id.clone(), cx);
            }))
            .child(label)
    }

    fn render_topbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let title = match &self.active_tab {
            NavTab::Overview => "Security Overview".to_string(),
            NavTab::Shield(id) => self
                .snapshot
                .shields
                .iter()
                .find(|s| s.id == *id)
                .map(|s| s.name.clone())
                .unwrap_or_else(|| "Shield".into()),
            NavTab::Activity => "Live Security Activity".to_string(),
            NavTab::Dns => "DNS & Blocky".to_string(),
            NavTab::Vpn => "Global VPN & Exceptions".to_string(),
            NavTab::OpenSnitch => "OpenSnitch Outbound Firewall".to_string(),
            NavTab::Edr => "EDR & Threat Monitor".to_string(),
            NavTab::Vaults => "Encrypted Vaults & Flatpaks".to_string(),
            NavTab::Services => "Services & Boot Daemons".to_string(),
            NavTab::Firmware => "BIOS & Hardware Firmware".to_string(),
            NavTab::Provision => "Distro Provisioning Plan (v2)".to_string(),
        };

        div()
            .flex()
            .items_center()
            .justify_between()
            .px_6()
            .py_4()
            .border_b_1()
            .border_color(rgb(BORDER_SUBTLE))
            .bg(rgb(BG_APP))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_xl()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(TEXT_PRIMARY))
                            .child(title),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(TEXT_MUTED))
                            .child(self.snapshot.platform.os_pretty.clone()),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .id("btn-export-md")
                            .px_3()
                            .py(px(6.0))
                            .rounded(px(6.0))
                            .bg(rgb(BG_CARD))
                            .border_1()
                            .border_color(rgb(BORDER_SUBTLE))
                            .cursor_pointer()
                            .hover(|s| s.border_color(rgb(ACCENT_BLUE)))
                            .text_xs()
                            .text_color(rgb(TEXT_PRIMARY))
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.export_report(false, cx);
                            }))
                            .child("Export Markdown"),
                    )
                    .child(
                        div()
                            .id("btn-export-json")
                            .px_3()
                            .py(px(6.0))
                            .rounded(px(6.0))
                            .bg(rgb(BG_CARD))
                            .border_1()
                            .border_color(rgb(BORDER_SUBTLE))
                            .cursor_pointer()
                            .hover(|s| s.border_color(rgb(ACCENT_BLUE)))
                            .text_xs()
                            .text_color(rgb(TEXT_PRIMARY))
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.export_report(true, cx);
                            }))
                            .child("Export JSON"),
                    )
                    .child(
                        div()
                            .id("btn-refresh")
                            .px_4()
                            .py(px(7.0))
                            .rounded_full()
                            .bg(rgb(ACCENT_BLUE))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT_ON_ACCENT))
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.trigger_refresh(cx);
                            }))
                            .child(if self.refreshing {
                                "Refreshing..."
                            } else {
                                "Refresh"
                            }),
                    ),
            )
    }

    fn render_overview(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (fg, bg) = severity_colors(self.snapshot.overall_status);
        let bar_pct = self.snapshot.overall_score as f32 / 100.0;

        let quick_actions: Vec<ActionSpec> = self
            .snapshot
            .shields
            .iter()
            .flat_map(|s| s.actions.iter().cloned())
            .filter(|a| {
                matches!(
                    a.id.as_str(),
                    "blocky-pause-5m"
                        | "blocky-resume"
                        | "warp-toggle"
                        | "vault-close-all"
                        | "open-flatseal"
                )
            })
            .collect();

        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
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
                                            .text_color(rgb(TEXT_MUTED))
                                            .child("OVERALL SECURITY SCORE"),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_3()
                                            .child(
                                                div()
                                                    .text_3xl()
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(rgb(fg))
                                                    .child(format!(
                                                        "{}/100",
                                                        self.snapshot.overall_score
                                                    )),
                                            )
                                            .child(render_badge(
                                                self.snapshot.overall_status.label(),
                                                fg,
                                                bg,
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .items_end()
                                    .gap_1()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(format!(
                                        "Distro: {} ({})",
                                        self.snapshot.platform.distro_kind.label(),
                                        self.snapshot.platform.mac_system.label()
                                    ))
                                    .child(format!("GPU: {}", self.snapshot.platform.gpu_vendor))
                                    .child(format!(
                                        "Firewall: {}",
                                        self.snapshot.platform.inbound_firewall.label()
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(8.0))
                            .rounded_full()
                            .bg(rgb(BG_ELEVATED))
                            .child(
                                div()
                                    .h_full()
                                    .w(relative(bar_pct))
                                    .rounded_full()
                                    .bg(rgb(fg)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .mt_1()
                            .children(quick_actions.iter().map(|a| self.render_action_button(a, cx))),
                    ),
            )
            .children(self.snapshot.shields.chunks(2).enumerate().map(|(row_idx, pair)| {
                div()
                    .id(SharedString::from(format!("shield-row-{row_idx}")))
                    .flex()
                    .gap_4()
                    .children(pair.iter().map(|shield| self.render_shield_card(shield, cx)))
            }))
    }

    fn render_shield_card(&self, shield: &ShieldReport, cx: &mut Context<Self>) -> Stateful<Div> {
        let (fg, bg) = severity_colors(shield.status);
        let id = shield.id.clone();
        let ok_cnt = shield.checks.iter().filter(|c| c.status == Severity::Ok).count();
        let warn_cnt = shield.checks.iter().filter(|c| c.status == Severity::Warn).count();
        let crit_cnt = shield.checks.iter().filter(|c| c.status == Severity::Critical).count();

        div()
            .id(SharedString::from(format!("card-{}", shield.id)))
            .flex_1()
            .min_w_0()
            .p_4()
            .rounded(px(10.0))
            .bg(rgb(BG_CARD))
            .border_1()
            .border_color(rgb(BORDER_SUBTLE))
            .cursor_pointer()
            .hover(|s| s.border_color(rgb(fg)).bg(rgb(BG_ELEVATED)))
            .on_click(cx.listener(move |this, _, _window, cx| {
                this.active_tab = NavTab::Shield(id.clone());
                cx.notify();
            }))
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
                            .text_base()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT_PRIMARY))
                            .child(shield.name.clone()),
                    )
                    .child(render_badge(
                        &format!("{} · {}/100", shield.status.label(), shield.score),
                        fg,
                        bg,
                    )),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(TEXT_MUTED))
                    .child(shield.tagline.clone()),
            )
            .child(
                div()
                    .flex()
                    .gap_3()
                    .mt_2()
                    .text_xs()
                    .child(div().text_color(rgb(COL_OK)).child(format!("{ok_cnt} OK")))
                    .child(div().text_color(rgb(COL_WARN)).child(format!("{warn_cnt} Warn")))
                    .child(div().text_color(rgb(COL_CRIT)).child(format!("{crit_cnt} Critical"))),
            )
    }

    fn render_shield_detail(&self, shield_id: &str, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(shield) = self.snapshot.shields.iter().find(|s| s.id == shield_id) else {
            return div().text_color(rgb(TEXT_MUTED)).child("Shield not found.");
        };

        let (fg, bg) = severity_colors(shield.status);

        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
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
                                    .text_sm()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(shield.tagline.clone()),
                            )
                            .child(render_badge(
                                &format!("{} · {}/100", shield.status.label(), shield.score),
                                fg,
                                bg,
                            )),
                    )
                    .when(!shield.actions.is_empty(), |el| {
                        el.child(
                            div()
                                .flex()
                                .flex_wrap()
                                .gap_2()
                                .children(
                                    shield.actions.iter().map(|a| self.render_action_button(a, cx)),
                                ),
                        )
                    }),
            )
            .children(shield.checks.iter().map(|c| {
                let (cfg, cbg) = severity_colors(c.status);
                div()
                    .p_4()
                    .rounded(px(12.0))
                    .bg(rgb(BG_CARD))
                    .border_1()
                    .border_color(rgb(BORDER_SUBTLE))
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
                                    .child(c.title.clone()),
                            )
                            .child(render_badge(c.status.label(), cfg, cbg)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(TEXT_MUTED))
                            .child(c.detail.clone()),
                    )
                    .when_some(c.remediation.clone(), |el, rem| {
                        el.child(
                            div()
                                .mt_1()
                                .px_2()
                                .py(px(4.0))
                                .rounded(px(4.0))
                                .bg(rgb(BG_ELEVATED))
                                .text_xs()
                                .text_color(rgb(COL_WARN))
                                .child(format!("Fix: {rem}")),
                        )
                    })
            }))
    }

    fn render_activity(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let filters = [
            (ActivityFilter::All, "All"),
            (ActivityFilter::Edr, "EDR Alerts"),
            (ActivityFilter::Blocky, "Blocky DNS"),
            (ActivityFilter::OpenSnitch, "OpenSnitch"),
            (ActivityFilter::Vault, "Vaults"),
        ];

        let filtered: Vec<&ActivityEvent> = self
            .activity
            .iter()
            .filter(|ev| match self.activity_filter {
                ActivityFilter::All => true,
                ActivityFilter::Edr => ev.source == ActivitySource::Edr,
                ActivityFilter::Blocky => ev.source == ActivitySource::Blocky,
                ActivityFilter::OpenSnitch => ev.source == ActivitySource::OpenSnitch,
                ActivityFilter::Vault => ev.source == ActivitySource::Vault,
            })
            .collect();

        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .gap_2()
                    .children(filters.iter().map(|(f, label)| {
                        let filter_val = *f;
                        let active = self.activity_filter == filter_val;
                        div()
                            .id(SharedString::from(format!("flt-{label}")))
                            .px_3()
                            .py(px(5.0))
                            .rounded_full()
                            .cursor_pointer()
                            .bg(rgb(if active { ACCENT_BLUE } else { BG_CARD }))
                            .border_1()
                            .border_color(rgb(if active { ACCENT_BLUE } else { BORDER_SUBTLE }))
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(if active { TEXT_ON_ACCENT } else { TEXT_PRIMARY }))
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                this.activity_filter = filter_val;
                                cx.notify();
                            }))
                            .child(*label)
                    })),
            )
            .when(filtered.is_empty(), |el| {
                el.child(
                    div()
                        .p_5()
                        .rounded(px(8.0))
                        .bg(rgb(BG_CARD))
                        .text_sm()
                        .text_color(rgb(TEXT_MUTED))
                        .child("No recent events for this filter."),
                )
            })
            .children(filtered.into_iter().map(|ev| {
                let (fg, bg) = severity_colors(ev.severity);
                div()
                    .px_4()
                    .py_3()
                    .rounded(px(12.0))
                    .bg(rgb(BG_CARD))
                    .border_1()
                    .border_color(rgb(BORDER_SUBTLE))
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .w(px(64.0))
                            .text_xs()
                            .text_color(rgb(TEXT_MUTED))
                            .child(ev.timestamp.clone()),
                    )
                    .child(render_badge(ev.source.label(), fg, bg))
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .child(ev.summary.clone()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(ev.detail.clone()),
                            ),
                    )
            }))
    }

    fn render_provision(&self) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .p_4()
                    .rounded(px(12.0))
                    .bg(rgb(BG_CARD))
                    .border_1()
                    .border_color(rgb(BORDER_SUBTLE))
                    .text_xs()
                    .text_color(rgb(TEXT_MUTED))
                    .child("Declarative security baseline blueprint for v2 distro provisioning (`aegisctl plan`). Captures live state and critical setup ordering rules."),
            )
            .children(self.provision_steps.iter().map(|st| {
                let (fg, bg) = match st.status {
                    ProvisionStatus::Applied => (COL_OK, COL_OK_BG),
                    ProvisionStatus::Pending => (COL_WARN, COL_WARN_BG),
                    ProvisionStatus::Manual => (ACCENT_BLUE, BG_ELEVATED),
                };
                div()
                    .p_4()
                    .rounded(px(12.0))
                    .bg(rgb(BG_CARD))
                    .border_1()
                    .border_color(rgb(BORDER_SUBTLE))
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
                                    .child(st.title.clone()),
                            )
                            .child(render_badge(st.status.label(), fg, bg)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(TEXT_MUTED))
                            .child(st.summary.clone()),
                    )
                    .when_some(st.lesson_note.clone(), |el, note| {
                        el.child(
                            div()
                                .mt_1()
                                .px_2()
                                .py(px(4.0))
                                .rounded(px(4.0))
                                .bg(rgb(BG_ELEVATED))
                                .text_xs()
                                .text_color(rgb(COL_WARN))
                                .child(format!("Key Rule: {note}")),
                        )
                    })
            }))
    }
}

impl Render for AegisSecurityApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content: AnyElement = match &self.active_tab {
            NavTab::Overview => self.render_overview(cx).into_any_element(),
            NavTab::Shield(id) => self.render_shield_detail(id, cx).into_any_element(),
            NavTab::Activity => self.render_activity(cx).into_any_element(),
            NavTab::Dns => self
                .dns_view
                .clone()
                .map(|v| v.into_any_element())
                .unwrap_or_else(|| div().into_any_element()),
            NavTab::Vpn => self
                .vpn_view
                .clone()
                .map(|v| v.into_any_element())
                .unwrap_or_else(|| div().into_any_element()),
            NavTab::OpenSnitch => self
                .opensnitch_view
                .clone()
                .map(|v| v.into_any_element())
                .unwrap_or_else(|| div().into_any_element()),
            NavTab::Edr => self
                .edr_view
                .clone()
                .map(|v| v.into_any_element())
                .unwrap_or_else(|| div().into_any_element()),
            NavTab::Vaults => self
                .vaults_view
                .clone()
                .map(|v| v.into_any_element())
                .unwrap_or_else(|| div().into_any_element()),
            NavTab::Services => self
                .services_view
                .clone()
                .map(|v| v.into_any_element())
                .unwrap_or_else(|| div().into_any_element()),
            NavTab::Firmware => self
                .firmware_view
                .clone()
                .map(|v| v.into_any_element())
                .unwrap_or_else(|| div().into_any_element()),
            NavTab::Provision => self.render_provision().into_any_element(),
        };

        div()
            .flex()
            .size_full()
            .bg(rgb(BG_APP))
            .text_color(rgb(TEXT_PRIMARY))
            .child(self.render_sidebar(cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(self.render_topbar(cx))
                    .when_some(self.status_banner.clone(), |el, (ok, msg)| {
                        el.child(div().mx_6().mt_3().child(render_inline_banner(
                            ok,
                            msg,
                            "dismiss-banner",
                            cx.listener(|this, _, _window, cx| {
                                this.status_banner = None;
                                cx.notify();
                            }),
                        )))
                    })
                    .child(
                        div()
                            .id("main-scroll-area")
                            .flex_1()
                            .overflow_y_scroll()
                            .p_6()
                            .child(content),
                    ),
            )
    }
}

fn parse_cli_args() -> (String, bool) {
    let mut page = "overview".to_string();
    let mut toggle = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--toggle" {
            toggle = true;
        } else if arg == "--page" {
            if let Some(p) = args.next() {
                page = p;
            }
        } else if let Some(p) = arg.strip_prefix("--page=") {
            page = p.to_string();
        }
    }
    (page, toggle)
}

fn ipc_socket_path() -> std::path::PathBuf {
    if let Ok(rt) = std::env::var("XDG_RUNTIME_DIR") {
        if !rt.is_empty() {
            return std::path::PathBuf::from(rt).join("aegis-ui.sock");
        }
    }
    let uid = aegis_core::sys::current_uid();
    std::path::PathBuf::from(format!("/tmp/aegis-ui-{uid}.sock"))
}

/// If another `aegis-ui` instance is already running, forward the requested command
/// (`toggle:<page>` or `show:<page>`) to it and return `true` so this invocation exits immediately.
fn try_focus_existing_instance(sock_path: &std::path::Path, page_arg: &str, toggle: bool) -> bool {
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    if let Ok(mut stream) = UnixStream::connect(sock_path) {
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        let cmd = if toggle {
            format!("toggle:{page_arg}")
        } else {
            format!("show:{page_arg}")
        };
        if writeln!(stream, "{cmd}").is_ok() {
            let _ = stream.flush();
            return true;
        }
    }
    false
}

struct IpcSocketGuard(std::path::PathBuf);

impl Drop for IpcSocketGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn bind_ipc_listener(
    sock_path: &std::path::Path,
) -> Option<(std::os::unix::net::UnixListener, IpcSocketGuard)> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    if sock_path.exists() {
        let _ = std::fs::remove_file(sock_path);
    }
    let listener = UnixListener::bind(sock_path).ok()?;
    let _ = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600));
    Some((listener, IpcSocketGuard(sock_path.to_path_buf())))
}

fn main() {
    let (page_arg, toggle) = parse_cli_args();
    let sock_path = ipc_socket_path();

    // Single-instance check: reuse open window (toggle minimize/restore on tray click,
    // or jump to the requested page on menu/notification click)!
    if try_focus_existing_instance(&sock_path, &page_arg, toggle) {
        return;
    }

    let ipc = bind_ipc_listener(&sock_path);
    let initial_tab = NavTab::from_page_arg(&page_arg);

    Application::new().run(move |cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(1180.0), px(780.0)), cx);
        let tab = initial_tab.clone();
        let window_handle = cx
            .open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: Some(TitlebarOptions {
                        title: Some("Aegis Control Center".into()),
                        ..Default::default()
                    }),
                    app_id: Some("aegis-ui".into()),
                    ..Default::default()
                },
                move |_window, cx| cx.new(|cx| AegisSecurityApp::new(tab, cx)),
            )
            .expect("failed to open Aegis Control Center window");

        // Listen for subsequent `aegis-ui [--toggle] --page <section>` requests and reuse this window
        if let Some((listener, _guard)) = ipc {
            let (tx, rx) = std::sync::mpsc::channel::<String>();
            std::thread::spawn(move || {
                use std::io::{BufRead, BufReader};
                for stream in listener.incoming().flatten() {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut line = String::new();
                    let mut reader = BufReader::new(stream);
                    if reader.read_line(&mut line).is_ok() {
                        let cmd = line.trim().to_string();
                        if tx
                            .send(if cmd.is_empty() {
                                "show:overview".into()
                            } else {
                                cmd
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            });

            let rx = Arc::new(std::sync::Mutex::new(rx));
            cx.spawn(async move |cx: &mut AsyncApp| {
                let _keep_socket_alive = _guard;
                loop {
                    let rx_clone = Arc::clone(&rx);
                    let next_cmd = cx
                        .background_executor()
                        .spawn(async move {
                            rx_clone.lock().ok().and_then(|r| r.recv().ok())
                        })
                        .await;
                    let Some(cmd) = next_cmd else {
                        break;
                    };
                    let (is_toggle, page) = if let Some(p) = cmd.strip_prefix("toggle:") {
                        (true, p.to_string())
                    } else if let Some(p) = cmd.strip_prefix("show:") {
                        (false, p.to_string())
                    } else {
                        (false, cmd)
                    };
                    let res = window_handle.update(cx, |app, window, cx| {
                        if is_toggle {
                            // If the user restored the window manually via taskbar, sync minimized flag
                            if window.is_window_active() {
                                app.minimized = false;
                            }
                            if !app.minimized {
                                app.minimized = true;
                                window.minimize_window();
                            } else {
                                app.minimized = false;
                                if page == "edr" {
                                    app.navigate_to(NavTab::Edr, cx);
                                }
                                window.activate_window();
                                cx.activate(true);
                            }
                        } else {
                            app.minimized = false;
                            app.navigate_to(NavTab::from_page_arg(&page), cx);
                            window.activate_window();
                            cx.activate(true);
                        }
                    });
                    if res.is_err() {
                        break;
                    }
                }
            })
            .detach();
        }
    });
}
