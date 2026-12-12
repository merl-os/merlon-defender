use crate::shell::ToolView;
use crate::theme::*;
use aegis_core::AegisEngine;
use aegis_core::model::ActionOutcome;
use aegis_core::sys;
use aegis_core::vpn_config::{
    self, VpnAppEntry, VpnCidrException, VpnDesktopEntry, VpnLiveState, VpnMode,
};
use gpui::prelude::FluentBuilder;
use gpui::*;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExceptionsTab {
    FlatpakApps,
    IpCidrs,
    NativeApps,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlatpakFilter {
    All,
    Bypassed,
    ViaVpn,
}

/// Prompts the user for text input via native desktop dialog (`kdialog` / `zenity`).
fn prompt_text_dialog(title: &str, prompt: &str, default_val: &str) -> Option<String> {
    if sys::command_exists("kdialog") {
        let out = sys::run_cmd(
            "kdialog",
            &["--title", title, "--inputbox", prompt, default_val],
        )
        .ok()?;
        if out.success {
            let val = out.stdout.trim().to_string();
            if !val.is_empty() {
                return Some(val);
            }
        }
        return None;
    }
    if sys::command_exists("zenity") {
        let out = sys::run_cmd(
            "zenity",
            &[
                "--entry",
                "--title",
                title,
                "--text",
                prompt,
                "--entry-text",
                default_val,
            ],
        )
        .ok()?;
        if out.success {
            let val = out.stdout.trim().to_string();
            if !val.is_empty() {
                return Some(val);
            }
        }
        return None;
    }
    None
}

/// Embeddable GNOME Libadwaita Dark Global VPN & Split-Tunnel Exceptions view.
/// Lets the user toggle global VPN (on/off + boot policy) and manage per-app,
/// native launcher, and destination IP/CIDR exceptions cleanly.
pub struct VpnView {
    engine: Arc<AegisEngine>,
    live: VpnLiveState,
    tab: ExceptionsTab,
    flatpak_filter: FlatpakFilter,
    refreshing: bool,
    busy: bool,
    status_banner: Option<(bool, String)>,
    last_refresh_label: String,
    _refresh_task: Task<()>,
}

impl VpnView {
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self::with_engine(Arc::new(AegisEngine::default()), cx)
    }

    pub fn with_engine(engine: Arc<AegisEngine>, cx: &mut Context<Self>) -> Self {
        let live = engine.vpn_state();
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
                    .spawn(async move { eng.vpn_state() })
                    .await;

                let updated = this.update(cx, |view, cx| {
                    view.live = next_live;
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
            tab: ExceptionsTab::FlatpakApps,
            flatpak_filter: FlatpakFilter::All,
            refreshing: false,
            busy: false,
            status_banner: None,
            last_refresh_label,
            _refresh_task: refresh_task,
        }
    }

    fn run_vpn_op(
        &mut self,
        label: String,
        op: impl FnOnce(Arc<AegisEngine>) -> Option<ActionOutcome> + Send + 'static,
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
                    let out = op(Arc::clone(&eng));
                    let st = eng.vpn_state();
                    (out, st)
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                if let Some(out) = outcome {
                    view.status_banner = Some((out.success, out.message));
                } else {
                    view.status_banner = None;
                }
                view.live = next_live;
                view.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                cx.notify();
            });
        })
        .detach();
    }

    fn render_status_card(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let connected = self.live.active && self.live.interface_up;
        let (badge_txt, badge_fg, badge_bg) = if connected {
            ("CONNECTED · WARP", COL_OK, COL_OK_BG)
        } else if self.live.active {
            ("STARTING", COL_WARN, COL_WARN_BG)
        } else {
            ("DISCONNECTED", COL_WARN, COL_WARN_BG)
        };

        let (boot_txt, boot_fg, boot_bg) = if self.live.enabled_at_boot {
            ("GLOBAL AT BOOT", ACCENT_BLUE, BG_ELEVATED)
        } else {
            ("MANUAL START", TEXT_MUTED, BG_ELEVATED)
        };

        let slice_txt = if self.live.bypass_slice_active {
            format!(
                "{} active · {} running",
                self.live.bypass_slice,
                self.live.running_bypass_units.len()
            )
        } else {
            format!("{} idle", self.live.bypass_slice)
        };

        let target_connect = !self.live.active;
        let toggle_label = if self.live.active {
            "Disconnect VPN"
        } else {
            "Connect VPN"
        };
        let toggle_bg = if self.live.active {
            COL_CRIT_BG
        } else {
            ACCENT_BLUE
        };
        let toggle_fg = if self.live.active {
            COL_CRIT
        } else {
            TEXT_ON_ACCENT
        };
        let toggle_border = if self.live.active {
            COL_CRIT
        } else {
            ACCENT_BLUE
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
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div()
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
                                            .child("Global VPN Tunnel"),
                                    )
                                    .child(render_badge(badge_txt, badge_fg, badge_bg))
                                    .child(render_badge(boot_txt, boot_fg, boot_bg)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(format!(
                                        "{} · iface `{}` · {} · {} exception(s) configured",
                                        self.live.service_unit,
                                        self.live.interface,
                                        slice_txt,
                                        self.live.total_exception_count()
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .id("vpn-quick-toggle")
                            .px_4()
                            .py(px(8.0))
                            .rounded(px(8.0))
                            .bg(rgb(toggle_bg))
                            .border_1()
                            .border_color(rgb(toggle_border))
                            .text_xs()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(toggle_fg))
                            .cursor_pointer()
                            .hover(|s| {
                                s.bg(rgb(if target_connect {
                                    ACCENT_HOVER
                                } else {
                                    BG_HOVER
                                }))
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if this.busy {
                                    return;
                                }
                                let label = if target_connect {
                                    "Connecting global VPN via Polkit".into()
                                } else {
                                    "Disconnecting global VPN via Polkit".into()
                                };
                                this.run_vpn_op(
                                    label,
                                    move |eng| {
                                        Some(vpn_config::set_vpn_active(
                                            target_connect,
                                            &eng.config,
                                            true,
                                        ))
                                    },
                                    cx,
                                );
                            }))
                            .child(toggle_label),
                    ),
            )
            // Live active processes currently bypassing VPN
            .when(!self.live.running_bypass_units.is_empty(), |card| {
                card.child(
                    div()
                        .pt_2()
                        .border_t_1()
                        .border_color(rgb(BORDER_SUBTLE))
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(TEXT_MUTED))
                                .child("Live outside VPN right now:"),
                        )
                        .children(self.live.running_bypass_units.iter().map(|unit| {
                            let pretty = unit
                                .strip_prefix("app-flatpak-")
                                .and_then(|s| s.rsplit_once('-').map(|(id, _)| id))
                                .unwrap_or(unit.as_str());
                            render_badge(pretty, COL_WARN, COL_WARN_BG)
                        })),
                )
            })
    }

    fn render_mode_selector(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(TEXT_PRIMARY))
                    .child("1. Global VPN Startup Policy"),
            )
            .child(
                div()
                    .flex()
                    .w_full()
                    .gap_3()
                    .children(VpnMode::ALL.iter().copied().map(|mode| {
                        let selected = self.live.mode == mode;
                        let border = if selected { ACCENT_BLUE } else { BORDER_SUBTLE };
                        let bg = if selected { BG_ELEVATED } else { BG_CARD };
                        div()
                            .id(SharedString::from(format!("vpn-mode-{}", mode.id())))
                            .flex_1()
                            .min_w_0()
                            .p_4()
                            .rounded(px(12.0))
                            .bg(rgb(bg))
                            .border_1()
                            .border_color(rgb(border))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(BG_HOVER)))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if this.busy || this.live.mode == mode {
                                    return;
                                }
                                this.run_vpn_op(
                                    format!("Switching VPN policy to {} via Polkit", mode.label()),
                                    move |eng| {
                                        Some(vpn_config::apply_vpn_mode(mode, &eng.config, true))
                                    },
                                    cx,
                                );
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
                                            .child(mode.label()),
                                    )
                                    .when(selected, |d| {
                                        d.child(render_badge("ACTIVE", TEXT_ON_ACCENT, ACCENT_BLUE))
                                    }),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(mode.description()),
                            )
                    })),
            )
    }

    fn render_exceptions_section(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tab_btn = |id: &'static str,
                       label: String,
                       target: ExceptionsTab,
                       cx: &mut Context<Self>| {
            let active = self.tab == target;
            div()
                .id(id)
                .px_3()
                .py(px(6.0))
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
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .child("2. Split-Tunnel Exceptions (Traffic Outside VPN)"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child("Apps and subnets listed as exceptions route directly over your physical NIC (`fwmark 0xca6c`)."),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(tab_btn(
                                "tab-vpn-flatpaks",
                                format!(
                                    "Flatpak Apps ({}/{})",
                                    self.live.bypassed_flatpak_count(),
                                    self.live.flatpak_apps.len()
                                ),
                                ExceptionsTab::FlatpakApps,
                                cx,
                            ))
                            .child(tab_btn(
                                "tab-vpn-cidrs",
                                format!("IP / CIDR ({})", self.live.cidr_exceptions.len()),
                                ExceptionsTab::IpCidrs,
                                cx,
                            ))
                            .child(tab_btn(
                                "tab-vpn-desktop",
                                format!(
                                    "Native Launchers ({})",
                                    self.live.bypassed_desktop_count()
                                ),
                                ExceptionsTab::NativeApps,
                                cx,
                            )),
                    ),
            )
            .child(match self.tab {
                ExceptionsTab::FlatpakApps => self.render_flatpak_tab(cx).into_any_element(),
                ExceptionsTab::IpCidrs => self.render_cidr_tab(cx).into_any_element(),
                ExceptionsTab::NativeApps => self.render_native_tab(cx).into_any_element(),
            })
    }

    fn render_flatpak_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let filtered: Vec<&VpnAppEntry> = self
            .live
            .flatpak_apps
            .iter()
            .filter(|a| match self.flatpak_filter {
                FlatpakFilter::All => true,
                FlatpakFilter::Bypassed => a.bypassed,
                FlatpakFilter::ViaVpn => !a.bypassed,
            })
            .collect();

        let chip = |id: &'static str, label: &'static str, f: FlatpakFilter, cx: &mut Context<Self>| {
            let active = self.flatpak_filter == f;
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
                    this.flatpak_filter = f;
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
                            .child(chip("fp-filter-all", "All Apps", FlatpakFilter::All, cx))
                            .child(chip(
                                "fp-filter-bypass",
                                "Bypassed (Direct)",
                                FlatpakFilter::Bypassed,
                                cx,
                            ))
                            .child(chip(
                                "fp-filter-vpn",
                                "Inside VPN",
                                FlatpakFilter::ViaVpn,
                                cx,
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(TEXT_MUTED))
                            .child("Instant user-space toggle (no root password required)"),
                    ),
            )
            .when(filtered.is_empty(), |d| {
                d.child(
                    div()
                        .py_4()
                        .text_xs()
                        .text_color(rgb(TEXT_MUTED))
                        .child("No Flatpak applications match the current filter."),
                )
            })
            .children(filtered.into_iter().map(|app| {
                let app_id = app.app_id.clone();
                let next_bypass = !app.bypassed;
                let (badge_txt, badge_fg, badge_bg) = if app.bypassed {
                    if app.running_in_bypass {
                        ("BYPASS · LIVE", COL_WARN, COL_WARN_BG)
                    } else {
                        ("DIRECT · BYPASS", COL_WARN, COL_WARN_BG)
                    }
                } else {
                    ("VIA VPN", COL_OK, COL_OK_BG)
                };
                let btn_label = if app.bypassed {
                    "Use VPN"
                } else {
                    "Bypass VPN"
                };

                div()
                    .px_3()
                    .py(px(10.0))
                    .rounded(px(10.0))
                    .bg(rgb(BG_APP))
                    .border_1()
                    .border_color(rgb(if app.bypassed {
                        COL_WARN_BG
                    } else {
                        BORDER_SUBTLE
                    }))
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
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(TEXT_PRIMARY))
                                            .child(app.name.clone()),
                                    )
                                    .child(render_badge(badge_txt, badge_fg, badge_bg)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(app.app_id.clone()),
                            ),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("vpn-fp-toggle-{}", app.app_id)))
                            .px_3()
                            .py(px(6.0))
                            .rounded(px(8.0))
                            .bg(rgb(if app.bypassed {
                                BG_ELEVATED
                            } else {
                                ACCENT_BLUE
                            }))
                            .border_1()
                            .border_color(rgb(if app.bypassed {
                                BORDER_SUBTLE
                            } else {
                                ACCENT_BLUE
                            }))
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(if app.bypassed {
                                TEXT_PRIMARY
                            } else {
                                TEXT_ON_ACCENT
                            }))
                            .cursor_pointer()
                            .hover(|s| {
                                s.bg(rgb(if app.bypassed {
                                    BG_HOVER
                                } else {
                                    ACCENT_HOVER
                                }))
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if this.busy {
                                    return;
                                }
                                let id = app_id.clone();
                                let verb = if next_bypass {
                                    format!("Adding {id} to VPN bypass slice")
                                } else {
                                    format!("Removing {id} from VPN bypass slice")
                                };
                                this.run_vpn_op(
                                    verb,
                                    move |eng| {
                                        Some(vpn_config::set_flatpak_vpn_bypass(
                                            &id,
                                            next_bypass,
                                            &eng.config,
                                        ))
                                    },
                                    cx,
                                );
                            }))
                            .child(btn_label),
                    )
            }))
    }

    fn render_cidr_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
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
                    .gap_3()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(TEXT_MUTED))
                            .child("Destination IPv4 / CIDR subnets routed directly via nftables (`table inet aegis_vpn_cidrs`, persistent across reboots). Local LAN subnets are already bypassed automatically."),
                    )
                    .child(
                        div()
                            .id("vpn-add-cidr")
                            .px_3()
                            .py(px(7.0))
                            .rounded(px(8.0))
                            .bg(rgb(ACCENT_BLUE))
                            .text_xs()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(TEXT_ON_ACCENT))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                if this.busy {
                                    return;
                                }
                                this.run_vpn_op(
                                    "Adding IP / CIDR exception".into(),
                                    move |eng| {
                                        let Some(cidr) = prompt_text_dialog(
                                            "Add VPN IP / CIDR Exception",
                                            "Enter IPv4 address or CIDR subnet to bypass VPN (e.g. 1.2.3.4 or 185.76.11.0/24):",
                                            "",
                                        ) else {
                                            return None;
                                        };
                                        let label = prompt_text_dialog(
                                            "Exception Label (Optional)",
                                            &format!("Optional label for {cidr} (Cancel or leave empty to skip):"),
                                            "",
                                        )
                                        .unwrap_or_default();
                                        Some(vpn_config::add_cidr_vpn_bypass(
                                            &cidr,
                                            &label,
                                            &eng.config,
                                            true,
                                        ))
                                    },
                                    cx,
                                );
                            }))
                            .child("+ Add IP / CIDR"),
                    ),
            )
            .when(self.live.cidr_exceptions.is_empty(), |d| {
                d.child(
                    div()
                        .py_4()
                        .text_xs()
                        .text_color(rgb(TEXT_MUTED))
                        .child("No custom destination IP / CIDR exceptions configured yet. Click \"+ Add IP / CIDR\" to exempt a server or subnet (e.g. banking, work gateway, or game server)."),
                )
            })
            .children(self.live.cidr_exceptions.iter().map(|entry: &VpnCidrException| {
                let cidr = entry.cidr.clone();
                let label_text = if entry.label.is_empty() {
                    "Direct ISP routing (fwmark 0xca6c)".to_string()
                } else {
                    entry.label.clone()
                };
                div()
                    .px_3()
                    .py(px(10.0))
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
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(rgb(TEXT_PRIMARY))
                                            .child(entry.cidr.clone()),
                                    )
                                    .child(render_badge("DIRECT · NFT", COL_WARN, COL_WARN_BG)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(label_text),
                            ),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("vpn-rm-cidr-{}", entry.cidr)))
                            .px_3()
                            .py(px(6.0))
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
                                let target = cidr.clone();
                                this.run_vpn_op(
                                    format!("Removing CIDR exception {target} via Polkit"),
                                    move |eng| {
                                        Some(vpn_config::remove_cidr_vpn_bypass(
                                            &target,
                                            &eng.config,
                                            true,
                                        ))
                                    },
                                    cx,
                                );
                            }))
                            .child("Remove"),
                    )
            }))
    }

    fn render_native_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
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
                    .gap_3()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(TEXT_MUTED))
                            .child("Native (non-Flatpak) `.desktop` launchers wrapped with `sin-warp` to run inside `vpnbypass.slice`. You can also run any terminal command outside VPN with `sin-warp <cmd>`."),
                    )
                    .child(
                        div()
                            .id("vpn-add-desktop")
                            .px_3()
                            .py(px(7.0))
                            .rounded(px(8.0))
                            .bg(rgb(ACCENT_BLUE))
                            .text_xs()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(TEXT_ON_ACCENT))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                if this.busy {
                                    return;
                                }
                                this.run_vpn_op(
                                    "Adding native .desktop VPN exception".into(),
                                    move |eng| {
                                        let Some(file) = prompt_text_dialog(
                                            "Add Native Desktop App Exception",
                                            "Enter a .desktop filename from ~/.local/share/applications or /usr/share/applications (e.g. rquickshare.desktop):",
                                            "",
                                        ) else {
                                            return None;
                                        };
                                        Some(vpn_config::set_desktop_vpn_bypass(
                                            &file,
                                            true,
                                            &eng.config,
                                        ))
                                    },
                                    cx,
                                );
                            }))
                            .child("+ Add .desktop App"),
                    ),
            )
            .when(self.live.desktop_apps.is_empty(), |d| {
                d.child(
                    div()
                        .py_4()
                        .text_xs()
                        .text_color(rgb(TEXT_MUTED))
                        .child("No native `.desktop` launchers found in `~/.local/share/applications`. Use \"+ Add .desktop App\" to override a system launcher."),
                )
            })
            .children(self.live.desktop_apps.iter().map(|app: &VpnDesktopEntry| {
                let fname = app.desktop_file.clone();
                let next_bypass = !app.bypassed;
                let (badge_txt, badge_fg, badge_bg) = if app.bypassed {
                    ("DIRECT · SIN-WARP", COL_WARN, COL_WARN_BG)
                } else {
                    ("VIA VPN", COL_OK, COL_OK_BG)
                };
                let btn_label = if app.bypassed {
                    "Use VPN"
                } else {
                    "Bypass VPN"
                };

                div()
                    .px_3()
                    .py(px(10.0))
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
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(TEXT_PRIMARY))
                                            .child(app.name.clone()),
                                    )
                                    .child(render_badge(badge_txt, badge_fg, badge_bg)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(app.desktop_file.clone()),
                            ),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("vpn-desk-{}", app.desktop_file)))
                            .px_3()
                            .py(px(6.0))
                            .rounded(px(8.0))
                            .bg(rgb(if app.bypassed {
                                BG_ELEVATED
                            } else {
                                ACCENT_BLUE
                            }))
                            .border_1()
                            .border_color(rgb(if app.bypassed {
                                BORDER_SUBTLE
                            } else {
                                ACCENT_BLUE
                            }))
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(if app.bypassed {
                                TEXT_PRIMARY
                            } else {
                                TEXT_ON_ACCENT
                            }))
                            .cursor_pointer()
                            .hover(|s| {
                                s.bg(rgb(if app.bypassed {
                                    BG_HOVER
                                } else {
                                    ACCENT_HOVER
                                }))
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if this.busy {
                                    return;
                                }
                                let f = fname.clone();
                                this.run_vpn_op(
                                    format!("Updating {f} VPN bypass"),
                                    move |eng| {
                                        Some(vpn_config::set_desktop_vpn_bypass(
                                            &f,
                                            next_bypass,
                                            &eng.config,
                                        ))
                                    },
                                    cx,
                                );
                            }))
                            .child(btn_label),
                    )
            }))
    }
}

impl ToolView for VpnView {
    fn tool_title(&self) -> String {
        "Global VPN & Split-Tunnel Exceptions".into()
    }

    fn tool_subtitle(&self) -> String {
        let state = if self.live.active && self.live.interface_up {
            "Connected"
        } else {
            "Disconnected"
        };
        format!(
            "{} ({}) · {} · {} exception(s)",
            self.live.service_unit,
            state,
            self.live.mode.label(),
            self.live.total_exception_count()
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
                .spawn(async move { eng.vpn_state() })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.live = next_live;
                view.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                view.refreshing = false;
                cx.notify();
            });
        })
        .detach();
    }
}

impl Render for VpnView {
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
                    "dismiss-vpn-banner",
                    cx.listener(|this, _, _, cx| {
                        this.status_banner = None;
                        cx.notify();
                    }),
                ))
            })
            .child(self.render_status_card(cx))
            .child(self.render_mode_selector(cx))
            .child(self.render_exceptions_section(cx))
    }
}
