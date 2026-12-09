use aegis_core::AegisEngine;
use aegis_core::model::{
    ActionOutcome, ActionSpec, ActivityEvent, ActivitySource, BiosReport, ProvisionStatus,
    ProvisionStep, Severity, ShieldReport, SystemSnapshot,
};
use aegis_core::report;
use aegis_core::shields::vaults::{VaultMonitorState, load_vault_state};
use aegis_core::vault_manager::{self, VaultPresetStatus};
use gpui::prelude::FluentBuilder;
use gpui::*;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

// Zed-inspired dark palette
const BG_APP: u32 = 0x161920;
const BG_SIDEBAR: u32 = 0x1b1f27;
const BG_CARD: u32 = 0x212630;
const BG_ELEVATED: u32 = 0x29303d;
const BORDER_SUBTLE: u32 = 0x2e3545;
const TEXT_PRIMARY: u32 = 0xe6edf3;
const TEXT_MUTED: u32 = 0x8b949e;
const ACCENT_BLUE: u32 = 0x58a6ff;

const COL_OK: u32 = 0x3fb950;
const COL_OK_BG: u32 = 0x182e21;
const COL_WARN: u32 = 0xd29922;
const COL_WARN_BG: u32 = 0x2f2716;
const COL_CRIT: u32 = 0xf85149;
const COL_CRIT_BG: u32 = 0x331b1c;
const COL_NA: u32 = 0x768390;
const COL_NA_BG: u32 = 0x252b36;

#[derive(Clone, PartialEq, Eq)]
enum NavTab {
    Overview,
    Shield(String),
    VaultManager,
    Activity,
    Bios,
    Provision,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActivityFilter {
    All,
    Blocky,
    OpenSnitch,
    Vault,
}

struct AegisApp {
    engine: Arc<AegisEngine>,
    active_tab: NavTab,
    activity_filter: ActivityFilter,
    snapshot: SystemSnapshot,
    activity: Vec<ActivityEvent>,
    bios: BiosReport,
    provision_steps: Vec<ProvisionStep>,
    vault_state: Option<VaultMonitorState>,
    vault_presets: Vec<VaultPresetStatus>,
    refreshing: bool,
    status_banner: Option<(bool, String)>,
    last_refresh_label: String,
    _refresh_task: Task<()>,
}

impl AegisApp {
    fn new(cx: &mut Context<Self>) -> Self {
        let engine = Arc::new(AegisEngine::default());
        let snapshot = engine.inspect();
        let activity = engine.collect_activity(50);
        let bios = engine.inspect_bios();
        let provision_steps = engine.provision_plan(&snapshot);
        let vault_state = load_vault_state(&engine.config);
        let vault_presets = engine.vault_presets();
        let refresh_secs = engine.config.refresh_interval_secs.max(3);
        let last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();

        let bg_engine = Arc::clone(&engine);
        let refresh_task = cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(refresh_secs))
                    .await;
                let eng = Arc::clone(&bg_engine);
                let (snap, act, plan, vst, vpre) = cx
                    .background_executor()
                    .spawn(async move {
                        let s = eng.inspect();
                        let a = eng.collect_activity(50);
                        let p = eng.provision_plan(&s);
                        let vs = load_vault_state(&eng.config);
                        let vp = eng.vault_presets();
                        (s, a, p, vs, vp)
                    })
                    .await;

                let updated = this.update(cx, |app, cx| {
                    app.snapshot = snap;
                    app.activity = act;
                    app.provision_steps = plan;
                    app.vault_state = vst;
                    app.vault_presets = vpre;
                    app.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                    app.refreshing = false;
                    cx.notify();
                });
                if updated.is_err() {
                    break;
                }
            }
        });

        Self {
            engine,
            active_tab: NavTab::Overview,
            activity_filter: ActivityFilter::All,
            snapshot,
            activity,
            bios,
            provision_steps,
            vault_state,
            vault_presets,
            refreshing: false,
            status_banner: None,
            last_refresh_label,
            _refresh_task: refresh_task,
        }
    }

    fn trigger_refresh(&mut self, cx: &mut Context<Self>) {
        if self.refreshing {
            return;
        }
        self.refreshing = true;
        cx.notify();

        let eng = Arc::clone(&self.engine);
        cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            let (snap, act, bios, plan, vst, vpre) = cx
                .background_executor()
                .spawn(async move {
                    let s = eng.inspect();
                    let a = eng.collect_activity(50);
                    let b = eng.inspect_bios();
                    let p = eng.provision_plan(&s);
                    let vs = load_vault_state(&eng.config);
                    let vp = eng.vault_presets();
                    (s, a, b, p, vs, vp)
                })
                .await;

            let _ = this.update(cx, |app, cx| {
                app.snapshot = snap;
                app.activity = act;
                app.bios = bios;
                app.provision_steps = plan;
                app.vault_state = vst;
                app.vault_presets = vpre;
                app.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                app.refreshing = false;
                cx.notify();
            });
        })
        .detach();
    }

    fn run_vault_op(
        &mut self,
        label: String,
        op: impl FnOnce() -> ActionOutcome + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        self.status_banner = Some((true, format!("{label}...")));
        cx.notify();

        let eng = Arc::clone(&self.engine);
        cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            let (outcome, snap, act, vst, vpre) = cx
                .background_executor()
                .spawn(async move {
                    let out = op();
                    let s = eng.inspect();
                    let a = eng.collect_activity(50);
                    let vs = load_vault_state(&eng.config);
                    let vp = eng.vault_presets();
                    (out, s, a, vs, vp)
                })
                .await;

            let _ = this.update(cx, |app, cx| {
                app.status_banner = Some((outcome.success, outcome.message));
                app.snapshot = snap;
                app.activity = act;
                app.vault_state = vst;
                app.vault_presets = vpre;
                app.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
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
            report::to_markdown(&self.snapshot, Some(&self.bios))
        };

        match std::fs::write(&path, content) {
            Ok(_) => {
                self.status_banner = Some((true, format!("Report exported to {}", path.display())));
            }
            Err(e) => {
                self.status_banner = Some((false, format!("Export failed: {e}")));
            }
        }
        cx.notify();
    }

    fn severity_colors(sev: Severity) -> (u32, u32) {
        match sev {
            Severity::Ok => (COL_OK, COL_OK_BG),
            Severity::Warn => (COL_WARN, COL_WARN_BG),
            Severity::Critical => (COL_CRIT, COL_CRIT_BG),
            Severity::NotApplicable => (COL_NA, COL_NA_BG),
        }
    }

    fn render_badge(label: &str, fg: u32, bg: u32) -> impl IntoElement {
        div()
            .px_2()
            .py(px(2.0))
            .rounded(px(4.0))
            .bg(rgb(bg))
            .border_1()
            .border_color(rgb(fg))
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgb(fg))
            .child(label.to_string())
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let overview_active = self.active_tab == NavTab::Overview;
        let vaults_mgr_active = self.active_tab == NavTab::VaultManager;
        let activity_active = self.active_tab == NavTab::Activity;
        let bios_active = self.active_tab == NavTab::Bios;
        let provision_active = self.active_tab == NavTab::Provision;
        let (overall_fg, _) = Self::severity_colors(self.snapshot.overall_status);
        let open_vaults = self.vault_state.as_ref().map(|v| v.open_count).unwrap_or(0);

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
                                    .child("AEGIS"),
                            )
                            .child(Self::render_badge(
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
            // Overview tab
            .child(self.sidebar_button("nav-overview", "Overview", None, overview_active, NavTab::Overview, cx))
            // Section label: Shields
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(TEXT_MUTED))
                    .px_2()
                    .mt_3()
                    .mb_1()
                    .child("SECURITY SHIELDS"),
            )
            .children(self.snapshot.shields.iter().map(|shield| {
                let id = shield.id.clone();
                let is_active = self.active_tab == NavTab::Shield(id.clone());
                let (dot_col, _) = Self::severity_colors(shield.status);
                self.sidebar_button(
                    SharedString::from(format!("nav-shield-{id}")),
                    &shield.name,
                    Some(dot_col),
                    is_active,
                    NavTab::Shield(id),
                    cx,
                )
            }))
            // Section label: System
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(TEXT_MUTED))
                    .px_2()
                    .mt_3()
                    .mb_1()
                    .child("MONITORING & DISTRO"),
            )
            .child(self.sidebar_button(
                "nav-vault-mgr",
                &format!("Vault Manager ({open_vaults} open)"),
                Some(if open_vaults > 0 { COL_OK } else { TEXT_MUTED }),
                vaults_mgr_active,
                NavTab::VaultManager,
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
            .child(self.sidebar_button(
                "nav-bios",
                "BIOS & Firmware (HSI)",
                Some(if self.bios.secure_boot_enabled { COL_OK } else { COL_CRIT }),
                bios_active,
                NavTab::Bios,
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
            // Spacer + footer status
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
            .px_2()
            .py(px(7.0))
            .rounded(px(6.0))
            .cursor_pointer()
            .bg(if active { rgb(BG_ELEVATED) } else { rgb(BG_SIDEBAR) })
            .border_1()
            .border_color(if active { rgb(ACCENT_BLUE) } else { rgb(BG_SIDEBAR) })
            .hover(|s| s.bg(rgb(BG_CARD)))
            .on_click(cx.listener(move |this, _, _window, cx| {
                this.active_tab = target.clone();
                cx.notify();
            }))
            .when_some(dot_color, |el, col| {
                el.child(div().w(px(8.0)).h(px(8.0)).rounded_full().bg(rgb(col)))
            })
            .child(
                div()
                    .text_sm()
                    .font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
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
            .py(px(6.0))
            .rounded(px(6.0))
            .bg(rgb(BG_ELEVATED))
            .border_1()
            .border_color(rgb(BORDER_SUBTLE))
            .cursor_pointer()
            .hover(|s| s.border_color(rgb(ACCENT_BLUE)).bg(rgb(0x313a4a)))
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
            NavTab::VaultManager => "Encrypted Vault Manager".to_string(),
            NavTab::Activity => "Live Security Activity".to_string(),
            NavTab::Bios => "BIOS & Hardware Security (HSI)".to_string(),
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
                            .px_3()
                            .py(px(6.0))
                            .rounded(px(6.0))
                            .bg(rgb(ACCENT_BLUE))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x79b8ff)))
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(0x0d1117))
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.trigger_refresh(cx);
                            }))
                            .child(if self.refreshing { "Refreshing..." } else { "Refresh" }),
                    ),
            )
    }

    fn render_overview(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (fg, bg) = Self::severity_colors(self.snapshot.overall_status);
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
            // Hero score banner
            .child(
                div()
                    .p_5()
                    .rounded(px(10.0))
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
                                                    .child(format!("{}/100", self.snapshot.overall_score)),
                                            )
                                            .child(Self::render_badge(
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
                                    .child(format!("Immutable ostree: {}", self.snapshot.platform.is_ostree))
                                    .child(format!("GPU: {}", self.snapshot.platform.gpu_vendor))
                                    .child(format!(
                                        "BIOS attributes API: {}",
                                        if self.snapshot.platform.has_firmware_attributes {
                                            "Supported"
                                        } else {
                                            "Read-only HSI"
                                        }
                                    )),
                            ),
                    )
                    // Progress bar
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
                    // Quick actions row
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .mt_1()
                            .children(quick_actions.iter().map(|a| self.render_action_button(a, cx))),
                    ),
            )
            // 2-column shield cards grid (paired rows)
            .children(self.snapshot.shields.chunks(2).enumerate().map(|(row_idx, pair)| {
                div()
                    .id(SharedString::from(format!("shield-row-{row_idx}")))
                    .flex()
                    .gap_4()
                    .children(pair.iter().map(|shield| self.render_shield_card(shield, cx)))
            }))
    }

    fn render_shield_card(&self, shield: &ShieldReport, cx: &mut Context<Self>) -> Stateful<Div> {
        let (fg, bg) = Self::severity_colors(shield.status);
        let id = shield.id.clone();
        let ok_cnt = shield.checks.iter().filter(|c| c.status == Severity::Ok).count();
        let warn_cnt = shield.checks.iter().filter(|c| c.status == Severity::Warn).count();
        let crit_cnt = shield.checks.iter().filter(|c| c.status == Severity::Critical).count();

        div()
            .id(SharedString::from(format!("card-{}", shield.id)))
            .flex_1()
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
                    .child(Self::render_badge(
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
            return div()
                .text_color(rgb(TEXT_MUTED))
                .child("Shield not found.");
        };

        let (fg, bg) = Self::severity_colors(shield.status);

        div()
            .flex()
            .flex_col()
            .gap_4()
            // Header card
            .child(
                div()
                    .p_4()
                    .rounded(px(10.0))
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
                            .child(Self::render_badge(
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
                                .children(shield.actions.iter().map(|a| self.render_action_button(a, cx))),
                        )
                    }),
            )
            // Checks list
            .children(shield.checks.iter().map(|c| {
                let (cfg, cbg) = Self::severity_colors(c.status);
                div()
                    .p_4()
                    .rounded(px(8.0))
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
                            .child(Self::render_badge(c.status.label(), cfg, cbg)),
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
                                .text_color(rgb(ACCENT_BLUE))
                                .child(format!("Remediation: {rem}")),
                        )
                    })
            }))
    }

    fn render_activity(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let filters = [
            (ActivityFilter::All, "All"),
            (ActivityFilter::Vault, "Vaults"),
            (ActivityFilter::Blocky, "Blocky DNS"),
            (ActivityFilter::OpenSnitch, "OpenSnitch"),
        ];

        let filtered: Vec<&ActivityEvent> = self
            .activity
            .iter()
            .filter(|ev| match self.activity_filter {
                ActivityFilter::All => true,
                ActivityFilter::Blocky => ev.source == ActivitySource::Blocky,
                ActivityFilter::OpenSnitch => ev.source == ActivitySource::OpenSnitch,
                ActivityFilter::Vault => ev.source == ActivitySource::Vault,
            })
            .collect();

        div()
            .flex()
            .flex_col()
            .gap_3()
            // Filter bar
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
                            .rounded(px(6.0))
                            .cursor_pointer()
                            .bg(rgb(if active { ACCENT_BLUE } else { BG_CARD }))
                            .border_1()
                            .border_color(rgb(if active { ACCENT_BLUE } else { BORDER_SUBTLE }))
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(if active { 0x0d1117 } else { TEXT_PRIMARY }))
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                this.activity_filter = filter_val;
                                cx.notify();
                            }))
                            .child(*label)
                    })),
            )
            // Events list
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
                let (fg, bg) = Self::severity_colors(ev.severity);
                div()
                    .px_4()
                    .py_3()
                    .rounded(px(8.0))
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
                    .child(Self::render_badge(ev.source.label(), fg, bg))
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

    fn render_bios(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let reboot_action = ActionSpec {
            id: "reboot-firmware".into(),
            shield_id: "hardware-firmware".into(),
            label: "Reboot to UEFI/BIOS".into(),
            description: "Restart into UEFI setup".into(),
            requires_root: true,
        };

        div()
            .flex()
            .flex_col()
            .gap_4()
            // Board & BIOS card
            .child(
                div()
                    .p_4()
                    .rounded(px(10.0))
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
                                    .child(format!("{} {}", self.bios.board_vendor, self.bios.board_name)),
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
                                        if self.bios.secure_boot_enabled { "ENABLED" } else { "DISABLED" },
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
                    .child(self.render_action_button(&reboot_action, cx)),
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
                        .py_2()
                        .rounded(px(6.0))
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
                let (fg, bg) = Self::severity_colors(item.status);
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
                            .child(div().text_xs().text_color(rgb(TEXT_MUTED)).child(item.detail.clone()))
                            .child(Self::render_badge(item.status.label(), fg, bg)),
                    )
            }))
    }

    fn render_vault_manager(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let autolock_on = self
            .vault_state
            .as_ref()
            .map(|v| v.autolock_enabled)
            .unwrap_or(true);
        let vaults = self
            .vault_state
            .as_ref()
            .map(|v| v.vaults.clone())
            .unwrap_or_default();

        div()
            .flex()
            .flex_col()
            .gap_4()
            // Top controls card
            .child(
                div()
                    .p_4()
                    .rounded(px(10.0))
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
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .child("Plasma Vaults (gocryptfs) + Live Auto-Lock"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(format!(
                                        "Auto-lock when idle: {} · Create isolated vaults for Telegram, WhatsApp, Steam, or custom profiles",
                                        if autolock_on { "ENABLED" } else { "PAUSED" }
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(
                                div()
                                    .id("btn-vm-toggle-autolock")
                                    .px_3()
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(rgb(BG_ELEVATED))
                                    .border_1()
                                    .border_color(rgb(BORDER_SUBTLE))
                                    .cursor_pointer()
                                    .hover(|s| s.border_color(rgb(ACCENT_BLUE)))
                                    .text_xs()
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.trigger_action("vault-toggle-autolock".into(), cx);
                                    }))
                                    .child(if autolock_on { "Pause Auto-Lock" } else { "Enable Auto-Lock" }),
                            )
                            .child(
                                div()
                                    .id("btn-vm-new-custom")
                                    .px_3()
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(rgb(ACCENT_BLUE))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(0x79b8ff)))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(0x0d1117))
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.run_vault_op(
                                            "Creating custom vault".into(),
                                            vault_manager::create_custom_vault_interactive,
                                            cx,
                                        );
                                    }))
                                    .child("+ New Custom Vault"),
                            ),
                    ),
            )
            // Configured Vaults (live status + active apps)
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(TEXT_PRIMARY))
                    .child("Configured Encrypted Vaults"),
            )
            .children(vaults.into_iter().map(|v| {
                let dev_for_btn = v.device.clone();
                let is_open = v.open;
                let vname = v.name.clone();
                let (fg, bg) = if is_open { (COL_OK, COL_OK_BG) } else { (COL_NA, COL_NA_BG) };
                let badge = if is_open {
                    match v.closing_in {
                        Some(s) => format!("OPEN · closing in {s}s"),
                        None => format!("OPEN · {} app(s)", v.apps.len()),
                    }
                } else {
                    format!("LOCKED · {}", v.backend)
                };

                div()
                    .p_4()
                    .rounded(px(8.0))
                    .bg(rgb(BG_CARD))
                    .border_1()
                    .border_color(rgb(if is_open { COL_OK } else { BORDER_SUBTLE }))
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
                                    .items_center()
                                    .gap_3()
                                    .child(
                                        div()
                                            .text_base()
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(rgb(TEXT_PRIMARY))
                                            .child(v.name.clone()),
                                    )
                                    .child(Self::render_badge(&badge, fg, bg)),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("btn-vault-toggle-{}", v.name)))
                                    .px_3()
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .bg(rgb(BG_ELEVATED))
                                    .border_1()
                                    .border_color(rgb(BORDER_SUBTLE))
                                    .cursor_pointer()
                                    .hover(|s| s.border_color(rgb(ACCENT_BLUE)))
                                    .text_xs()
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .on_click(cx.listener(move |this, _, _window, cx| {
                                        let dev = dev_for_btn.clone();
                                        let label = if is_open {
                                            format!("Locking vault '{vname}'")
                                        } else {
                                            format!("Unlocking vault '{vname}'")
                                        };
                                        this.run_vault_op(
                                            label,
                                            move || {
                                                if is_open {
                                                    vault_manager::close_vault_by_device(&dev)
                                                } else {
                                                    vault_manager::open_vault_by_device(&dev)
                                                }
                                            },
                                            cx,
                                        );
                                    }))
                                    .child(if is_open { "Lock Vault" } else { "Unlock Vault" }),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(TEXT_MUTED))
                            .child(format!("Mount: {}", v.mount_point)),
                    )
                    .when(is_open && !v.apps.is_empty(), |el| {
                        el.children(v.apps.into_iter().map(|app| {
                            div()
                                .px_3()
                                .py(px(5.0))
                                .rounded(px(5.0))
                                .bg(rgb(BG_ELEVATED))
                                .flex()
                                .justify_between()
                                .text_xs()
                                .child(div().text_color(rgb(TEXT_PRIMARY)).child(app.name))
                                .child(
                                    div()
                                        .text_color(rgb(TEXT_MUTED))
                                        .child(format!("{} proc · {} open handles", app.processes, app.handles)),
                                )
                        }))
                    })
            }))
            // App Vault Presets (Telegram, WhatsApp, Steam)
            .child(
                div()
                    .mt_2()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(TEXT_PRIMARY))
                    .child("One-Click App Vault Presets (Telegram, WhatsApp, Steam)"),
            )
            .children(self.vault_presets.iter().map(|ps| {
                let pid = ps.preset.id.clone();
                let vname = ps.preset.vault_name.clone();
                let app_name = ps.preset.app_name.clone();
                let (fg, bg, badge_txt) = if ps.profile_bound {
                    (COL_OK, COL_OK_BG, "BOUND & PROTECTED")
                } else if ps.vault_exists {
                    (COL_WARN, COL_WARN_BG, "VAULT CREATED · UNBOUND")
                } else {
                    (COL_NA, COL_NA_BG, "NOT CREATED")
                };

                div()
                    .p_4()
                    .rounded(px(8.0))
                    .bg(rgb(BG_CARD))
                    .border_1()
                    .border_color(rgb(BORDER_SUBTLE))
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
                                            .child(format!("{} → Vault '{}'", ps.preset.app_name, ps.preset.vault_name)),
                                    )
                                    .child(Self::render_badge(badge_txt, fg, bg)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(ps.preset.description.clone()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(format!(
                                        "Flatpak installed: {} · Vault mounted: {}",
                                        if ps.app_installed { "yes" } else { "not yet" },
                                        if ps.vault_open { "open" } else { "locked" }
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .when(!ps.vault_exists, |el| {
                                let vn = vname.clone();
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("btn-create-{pid}")))
                                        .px_3()
                                        .py(px(6.0))
                                        .rounded(px(6.0))
                                        .bg(rgb(ACCENT_BLUE))
                                        .cursor_pointer()
                                        .hover(|s| s.bg(rgb(0x79b8ff)))
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(0x0d1117))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            let vn2 = vn.clone();
                                            this.run_vault_op(
                                                format!("Creating vault '{vn2}'"),
                                                move || vault_manager::create_vault(&vn2, None),
                                                cx,
                                            );
                                        }))
                                        .child(format!("Create '{}' Vault", ps.preset.vault_name)),
                                )
                            })
                            .child({
                                let pid2 = pid.clone();
                                let an = app_name.clone();
                                div()
                                    .id(SharedString::from(format!("btn-bind-{pid}")))
                                    .px_3()
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(rgb(BG_ELEVATED))
                                    .border_1()
                                    .border_color(rgb(BORDER_SUBTLE))
                                    .cursor_pointer()
                                    .hover(|s| s.border_color(rgb(ACCENT_BLUE)))
                                    .text_xs()
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .on_click(cx.listener(move |this, _, _window, cx| {
                                        let p = pid2.clone();
                                        this.run_vault_op(
                                            format!("Binding {an} to vault"),
                                            move || vault_manager::bind_preset(&p),
                                            cx,
                                        );
                                    }))
                                    .child(if ps.profile_bound { "Re-bind Launcher" } else { "Bind App & Launcher" })
                            }),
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
                    .rounded(px(10.0))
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
                    .rounded(px(8.0))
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
                            .child(Self::render_badge(st.status.label(), fg, bg)),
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

impl Render for AegisApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content: AnyElement = match &self.active_tab {
            NavTab::Overview => self.render_overview(cx).into_any_element(),
            NavTab::Shield(id) => self.render_shield_detail(id, cx).into_any_element(),
            NavTab::VaultManager => self.render_vault_manager(cx).into_any_element(),
            NavTab::Activity => self.render_activity(cx).into_any_element(),
            NavTab::Bios => self.render_bios(cx).into_any_element(),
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
                    .h_full()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(self.render_topbar(cx))
                    .when_some(self.status_banner.clone(), |el, (ok, msg)| {
                        let (fg, bg) = if ok { (COL_OK, COL_OK_BG) } else { (COL_CRIT, COL_CRIT_BG) };
                        el.child(
                            div()
                                .mx_6()
                                .mt_3()
                                .px_3()
                                .py_2()
                                .rounded(px(6.0))
                                .bg(rgb(bg))
                                .border_1()
                                .border_color(rgb(fg))
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(div().text_xs().text_color(rgb(fg)).child(msg))
                                .child(
                                    div()
                                        .id("dismiss-banner")
                                        .cursor_pointer()
                                        .text_xs()
                                        .text_color(rgb(TEXT_MUTED))
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.status_banner = None;
                                            cx.notify();
                                        }))
                                        .child("Dismiss"),
                                ),
                        )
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

fn main() {
    Application::new().run(|cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(1160.0), px(760.0)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("Aegis Security Center".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            |_window, cx| cx.new(AegisApp::new),
        )
        .expect("failed to open Aegis Security Center window");
    });
}
