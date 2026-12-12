use crate::shell::ToolView;
use crate::theme::*;
use aegis_core::AegisEngine;
use aegis_core::model::ActionOutcome;
use aegis_core::shields::vaults::{VaultMonitorState, load_vault_state};
use aegis_core::vault_manager::{self, FlatpakAppVaultInfo, FlatpakVaultMode, format_bytes};
use aegis_core::wallet::{self, WalletStatus};
use gpui::prelude::FluentBuilder;
use gpui::*;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FlatpakVaultFilter {
    All,
    Protected,
    Unprotected,
}

/// Embeddable Encrypted Vaults + Universal Flatpak Vaulting manager view.
/// Can be embedded inside a Control Panel or launched standalone via `aegis-vaults`.
pub struct VaultsView {
    engine: Arc<AegisEngine>,
    vault_state: Option<VaultMonitorState>,
    wallet_status: WalletStatus,
    flatpak_apps: Vec<FlatpakAppVaultInfo>,
    flatpak_filter: FlatpakVaultFilter,
    refreshing: bool,
    status_banner: Option<(bool, String)>,
    last_refresh_label: String,
    _refresh_task: Task<()>,
    _monitor_task: Task<()>,
}

impl VaultsView {
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self::with_engine(Arc::new(AegisEngine::default()), cx)
    }

    pub fn with_engine(engine: Arc<AegisEngine>, cx: &mut Context<Self>) -> Self {
        let vault_state = load_vault_state(&engine.config);
        let wallet_status = engine.wallet_status();
        let flatpak_apps = engine.flatpak_vault_apps();
        let refresh_secs = engine.config.refresh_interval_secs.max(30);
        let last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();

        let bg_engine = Arc::clone(&engine);
        let refresh_task = cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(refresh_secs))
                    .await;
                let eng = Arc::clone(&bg_engine);
                let (vst, wst, fp_apps) = cx
                    .background_executor()
                    .spawn(async move {
                        let vs = load_vault_state(&eng.config);
                        let ws = eng.wallet_status();
                        let fp = eng.flatpak_vault_apps();
                        (vs, ws, fp)
                    })
                    .await;

                let updated = this.update(cx, |view, cx| {
                    view.vault_state = vst;
                    view.wallet_status = wst;
                    view.flatpak_apps = fp_apps;
                    view.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                    view.refreshing = false;
                    cx.notify();
                });
                if updated.is_err() {
                    break;
                }
            }
        });

        // Lightweight 3s live monitor poll reading only tmpfs vault-monitor.json (0 subprocesses!)
        let mon_cfg = engine.config.clone();
        let monitor_task = cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(3))
                    .await;
                let cfg = mon_cfg.clone();
                let vst = cx
                    .background_executor()
                    .spawn(async move { load_vault_state(&cfg) })
                    .await;
                let updated = this.update(cx, |view, cx| {
                    view.vault_state = vst;
                    cx.notify();
                });
                if updated.is_err() {
                    break;
                }
            }
        });

        Self {
            engine,
            vault_state,
            wallet_status,
            flatpak_apps,
            flatpak_filter: FlatpakVaultFilter::All,
            refreshing: false,
            status_banner: None,
            last_refresh_label,
            _refresh_task: refresh_task,
            _monitor_task: monitor_task,
        }
    }

    pub fn open_vault_count(&self) -> usize {
        self.vault_state.as_ref().map(|v| v.open_count).unwrap_or(0)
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
            let (outcome, vst, wst, fp_apps) = cx
                .background_executor()
                .spawn(async move {
                    let out = op();
                    let vs = load_vault_state(&eng.config);
                    let ws = eng.wallet_status();
                    let fp = eng.flatpak_vault_apps();
                    (out, vs, ws, fp)
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.status_banner = Some((outcome.success, outcome.message));
                view.vault_state = vst;
                view.wallet_status = wst;
                view.flatpak_apps = fp_apps;
                view.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                cx.notify();
            });
        })
        .detach();
    }
}

impl ToolView for VaultsView {
    fn tool_title(&self) -> String {
        "Encrypted Vaults & Universal Flatpak Vaulting".into()
    }

    fn tool_subtitle(&self) -> String {
        let open = self.open_vault_count();
        let enc = self
            .flatpak_apps
            .iter()
            .filter(|a| matches!(a.mode, FlatpakVaultMode::DirectVault))
            .count();
        format!(
            "gocryptfs per-app isolation · {open} open vault(s) · {enc}/{} Flatpak apps encrypted",
            self.flatpak_apps.len()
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
            let (vst, wst, fp_apps) = cx
                .background_executor()
                .spawn(async move {
                    let vs = load_vault_state(&eng.config);
                    let ws = eng.wallet_status();
                    let fp = eng.flatpak_vault_apps();
                    (vs, ws, fp)
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.vault_state = vst;
                view.wallet_status = wst;
                view.flatpak_apps = fp_apps;
                view.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                view.refreshing = false;
                cx.notify();
            });
        })
        .detach();
    }
}

impl Render for VaultsView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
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

        let eng_for_autolock = Arc::clone(&self.engine);
        let eng_for_lock_all = Arc::clone(&self.engine);
        let open_count = self.open_vault_count();

        div()
            .flex()
            .flex_col()
            .gap_4()
            .when_some(self.status_banner.clone(), |el, (ok, msg)| {
                el.child(render_inline_banner(
                    ok,
                    msg,
                    "vaults-banner-dismiss",
                    cx.listener(|this, _, _window, cx| {
                        this.status_banner = None;
                        cx.notify();
                    }),
                ))
            })
            // Aegis Master Wallet (oo7) card
            .child({
                let wallet_ready = self.wallet_status.initialized;
                let managed_cnt = self.wallet_status.managed_vaults.len();
                let (w_fg, w_bg, w_badge) = if wallet_ready {
                    (
                        COL_OK,
                        COL_OK_BG,
                        format!("oo7 ACTIVE · {managed_cnt} KEY(S)"),
                    )
                } else {
                    (COL_WARN, COL_WARN_BG, "NOT INITIALIZED".to_string())
                };

                div()
                    .p_4()
                    .rounded(px(12.0))
                    .bg(rgb(BG_CARD))
                    .border_1()
                    .border_color(rgb(if wallet_ready { COL_OK } else { COL_WARN }))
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
                                            .child("Aegis Master Wallet (oo7 Keyring)"),
                                    )
                                    .child(render_badge(&w_badge, w_fg, w_bg)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child("ONE Master Password protects unique 256-bit random keys for every vault — prompted on each unlock (Zero-Trust)."),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .when(!wallet_ready, |el| {
                                el.child(
                                    div()
                                        .id("btn-wallet-init")
                                        .px_3()
                                        .py(px(7.0))
                                        .rounded(px(8.0))
                                        .bg(rgb(ACCENT_BLUE))
                                        .cursor_pointer()
                                        .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(TEXT_ON_ACCENT))
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.run_vault_op(
                                                "Initializing Aegis Master Wallet (oo7)".into(),
                                                || wallet::init_wallet_interactive(None),
                                                cx,
                                            );
                                        }))
                                        .child("Setup Master Password"),
                                )
                            })
                            .when(wallet_ready, |el| {
                                el.child(
                                    div()
                                        .id("btn-wallet-chpw")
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
                                            this.run_vault_op(
                                                "Changing Aegis Master Password".into(),
                                                || {
                                                    wallet::change_master_password_interactive(
                                                        None, None,
                                                    )
                                                },
                                                cx,
                                            );
                                        }))
                                        .child("Change Master Password"),
                                )
                            }),
                    )
            })
            // Top controls card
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
                                        "Auto-lock when idle: {} · Encrypt any Flatpak directly on ~/.var/app/<app_id> or create custom folder vaults",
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
                                    .on_click(cx.listener(move |this, _, _window, cx| {
                                        let eng = Arc::clone(&eng_for_autolock);
                                        this.run_vault_op(
                                            "Toggling vault auto-lock".into(),
                                            move || eng.execute_action("vault-toggle-autolock", true),
                                            cx,
                                        );
                                    }))
                                    .child(if autolock_on {
                                        "Pause Auto-Lock"
                                    } else {
                                        "Enable Auto-Lock"
                                    }),
                            )
                            .when(open_count > 0, |el| {
                                el.child(
                                    div()
                                        .id("btn-vm-lock-all")
                                        .px_3()
                                        .py(px(6.0))
                                        .rounded(px(6.0))
                                        .bg(rgb(COL_WARN_BG))
                                        .border_1()
                                        .border_color(rgb(COL_WARN))
                                        .cursor_pointer()
                                        .hover(|s| s.bg(rgb(BG_HOVER)))
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(COL_WARN))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            let eng = Arc::clone(&eng_for_lock_all);
                                            this.run_vault_op(
                                                "Closing all open vaults".into(),
                                                move || eng.execute_action("vault-close-all", false),
                                                cx,
                                            );
                                        }))
                                        .child(format!("Lock All ({open_count})")),
                                )
                            })
                            .child(
                                div()
                                    .id("btn-vm-new-custom")
                                    .px_3()
                                    .py(px(7.0))
                                    .rounded(px(8.0))
                                    .bg(rgb(ACCENT_BLUE))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT_ON_ACCENT))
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
            // Configured Vaults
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
                let (fg, bg) = if is_open {
                    (COL_OK, COL_OK_BG)
                } else {
                    (COL_NA, COL_NA_BG)
                };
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
                    .rounded(px(12.0))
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
                                    .child(render_badge(&badge, fg, bg)),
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
                                .child(div().text_color(rgb(TEXT_MUTED)).child(format!(
                                    "{} proc · {} open handles",
                                    app.processes, app.handles
                                )))
                        }))
                    })
            }))
            // Recommended Sensitive Flatpaks to Encrypt
            .when(
                self.flatpak_apps.iter().any(|a| {
                    matches!(a.mode, FlatpakVaultMode::Unprotected)
                        && a.recommended_to_encrypt
                        && !a.suggestion_dismissed
                }),
                |el| {
                    let pending: Vec<FlatpakAppVaultInfo> = self
                        .flatpak_apps
                        .iter()
                        .filter(|a| {
                            matches!(a.mode, FlatpakVaultMode::Unprotected)
                                && a.recommended_to_encrypt
                                && !a.suggestion_dismissed
                        })
                        .cloned()
                        .collect();

                    el.child(
                        div()
                            .mt_2()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(COL_WARN))
                                    .child(format!(
                                        "Recommended Sensitive Apps to Encrypt ({})",
                                        pending.len()
                                    )),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child("Detected unprotected apps that store sensitive sessions, chats, or credentials"),
                            ),
                    )
                    .children(pending.into_iter().map(|app| {
                        let aid_enc = app.app_id.clone();
                        let aid_dis = app.app_id.clone();
                        let aname_enc = app.name.clone();
                        let aname_dis = app.name.clone();

                        div()
                            .px_4()
                            .py_3()
                            .rounded(px(8.0))
                            .bg(rgb(COL_WARN_BG))
                            .border_1()
                            .border_color(rgb(COL_WARN))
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
                                                    .child(app.name.clone()),
                                            )
                                            .child(render_badge("RECOMMENDED", COL_WARN, BG_CARD)),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(TEXT_MUTED))
                                            .child(format!(
                                                "{} · Data: {}{}",
                                                app.app_id,
                                                format_bytes(app.data_size_bytes),
                                                if app.running {
                                                    " · close app before encrypting"
                                                } else {
                                                    ""
                                                }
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
                                            .id(SharedString::from(format!("btn-sug-dis-{aid_dis}")))
                                            .px_3()
                                            .py(px(6.0))
                                            .rounded(px(6.0))
                                            .bg(rgb(BG_ELEVATED))
                                            .border_1()
                                            .border_color(rgb(BORDER_SUBTLE))
                                            .cursor_pointer()
                                            .hover(|s| s.border_color(rgb(TEXT_MUTED)))
                                            .text_xs()
                                            .text_color(rgb(TEXT_MUTED))
                                            .on_click(cx.listener(move |this, _, _window, cx| {
                                                let id = aid_dis.clone();
                                                this.run_vault_op(
                                                    format!("Muting reminders for {aname_dis}"),
                                                    move || {
                                                        vault_manager::dismiss_flatpak_suggestion(
                                                            &id,
                                                        )
                                                    },
                                                    cx,
                                                );
                                            }))
                                            .child("Don't remind me"),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("btn-sug-enc-{aid_enc}")))
                                            .px_3()
                                            .py(px(7.0))
                                            .rounded(px(8.0))
                                            .bg(rgb(ACCENT_BLUE))
                                            .cursor_pointer()
                                            .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(TEXT_ON_ACCENT))
                                            .on_click(cx.listener(move |this, _, _window, cx| {
                                                let id = aid_enc.clone();
                                                this.run_vault_op(
                                                    format!("Encrypting {aname_enc} ({id})"),
                                                    move || {
                                                        vault_manager::encrypt_flatpak_app(
                                                            &id, None,
                                                        )
                                                    },
                                                    cx,
                                                );
                                            }))
                                            .child("Encrypt App (Vault)"),
                                    ),
                            )
                    }))
                },
            )
            // Universal Flatpak Vaulting
            .child({
                let total_fp = self.flatpak_apps.len();
                let protected_fp = self
                    .flatpak_apps
                    .iter()
                    .filter(|a| !matches!(a.mode, FlatpakVaultMode::Unprotected))
                    .count();
                let fp_filters = [
                    (FlatpakVaultFilter::All, "All"),
                    (FlatpakVaultFilter::Protected, "Encrypted"),
                    (FlatpakVaultFilter::Unprotected, "Unprotected"),
                ];

                div()
                    .mt_2()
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
                                    .child(format!(
                                        "Universal Flatpak Vaulting ({protected_fp}/{total_fp} protected)"
                                    )),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child("Encrypt any installed Flatpak directly on ~/.var/app/<app_id> (zero symlinks, auto-unlock on launch, auto-lock on close)"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .children(fp_filters.iter().map(|(f, label)| {
                                let fv = *f;
                                let active = self.flatpak_filter == fv;
                                div()
                                    .id(SharedString::from(format!("fp-flt-{label}")))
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
                                    .text_color(rgb(if active { TEXT_ON_ACCENT } else { TEXT_PRIMARY }))
                                    .on_click(cx.listener(move |this, _, _window, cx| {
                                        this.flatpak_filter = fv;
                                        cx.notify();
                                    }))
                                    .child(*label)
                            })),
                    )
            })
            .children({
                let filtered_fp: Vec<FlatpakAppVaultInfo> = self
                    .flatpak_apps
                    .iter()
                    .filter(|a| match self.flatpak_filter {
                        FlatpakVaultFilter::All => true,
                        FlatpakVaultFilter::Protected => {
                            !matches!(a.mode, FlatpakVaultMode::Unprotected)
                        }
                        FlatpakVaultFilter::Unprotected => {
                            matches!(a.mode, FlatpakVaultMode::Unprotected)
                        }
                    })
                    .cloned()
                    .collect();

                filtered_fp.into_iter().map(|app| {
                    let app_id = app.app_id.clone();
                    let app_name = app.name.clone();
                    let (fg, bg, badge_txt) = match &app.mode {
                        FlatpakVaultMode::DirectVault => {
                            if app.vault_open {
                                (COL_OK, COL_OK_BG, "ENCRYPTED · OPEN".to_string())
                            } else {
                                (ACCENT_BLUE, BG_ELEVATED, "ENCRYPTED · LOCKED".to_string())
                            }
                        }
                        FlatpakVaultMode::Unprotected => {
                            (COL_NA, COL_NA_BG, "UNPROTECTED".to_string())
                        }
                    };

                    let subtitle = format!(
                        "{} · {} · Data: {}{}{}",
                        app.app_id,
                        if app.version.is_empty() {
                            "flatpak"
                        } else {
                            &app.version
                        },
                        format_bytes(app.data_size_bytes),
                        if app.launcher_wrapped {
                            " · launcher wrapped"
                        } else {
                            ""
                        },
                        if app.running { " · RUNNING" } else { "" },
                    );

                    let is_direct = matches!(app.mode, FlatpakVaultMode::DirectVault);
                    let is_unprotected = matches!(app.mode, FlatpakVaultMode::Unprotected);
                    let is_recommended =
                        is_unprotected && app.recommended_to_encrypt && !app.suggestion_dismissed;
                    let is_open = app.vault_open;
                    let dev_opt = app.vault_device.clone();

                    div()
                        .px_4()
                        .py_3()
                        .rounded(px(8.0))
                        .bg(rgb(BG_CARD))
                        .border_1()
                        .border_color(rgb(if is_direct {
                            if is_open { COL_OK } else { ACCENT_BLUE }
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
                                                .child(app.name.clone()),
                                        )
                                        .child(render_badge(&badge_txt, fg, bg))
                                        .when(app.managed_by_wallet, |el| {
                                            el.child(render_badge(
                                                "WALLET: oo7",
                                                ACCENT_BLUE,
                                                BG_ELEVATED,
                                            ))
                                        })
                                        .when(is_recommended, |el| {
                                            el.child(render_badge(
                                                "RECOMMENDED",
                                                COL_WARN,
                                                COL_WARN_BG,
                                            ))
                                        }),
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
                                .gap_2()
                                .when(is_unprotected, |el| {
                                    let aid = app_id.clone();
                                    let aname = app_name.clone();
                                    el.child(
                                        div()
                                            .id(SharedString::from(format!("btn-fp-enc-{aid}")))
                                            .px_3()
                                            .py(px(7.0))
                                            .rounded(px(8.0))
                                            .bg(rgb(ACCENT_BLUE))
                                            .cursor_pointer()
                                            .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(TEXT_ON_ACCENT))
                                            .on_click(cx.listener(move |this, _, _window, cx| {
                                                let id = aid.clone();
                                                this.run_vault_op(
                                                    format!("Encrypting {aname} ({id})"),
                                                    move || {
                                                        vault_manager::encrypt_flatpak_app(
                                                            &id, None,
                                                        )
                                                    },
                                                    cx,
                                                );
                                            }))
                                            .child("Encrypt App (Vault)"),
                                    )
                                })
                                .when(is_direct, |el| {
                                    let aid_toggle = app_id.clone();
                                    let aid_dec = app_id.clone();
                                    let aname_toggle = app_name.clone();
                                    let aname_dec = app_name.clone();
                                    let dev_toggle = dev_opt.clone();
                                    el.child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "btn-fp-tgl-{aid_toggle}"
                                            )))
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
                                                let id = aid_toggle.clone();
                                                let dev = dev_toggle.clone();
                                                let label = if is_open {
                                                    format!("Locking {aname_toggle}")
                                                } else {
                                                    format!("Unlocking {aname_toggle}")
                                                };
                                                this.run_vault_op(
                                                    label,
                                                    move || match (is_open, dev) {
                                                        (true, Some(d)) => {
                                                            vault_manager::close_vault_by_device(&d)
                                                        }
                                                        (false, Some(d)) => {
                                                            vault_manager::open_vault_by_device(&d)
                                                        }
                                                        (true, None) => {
                                                            vault_manager::close_vault_by_name_or_app(
                                                                &id,
                                                            )
                                                        }
                                                        (false, None) => {
                                                            vault_manager::open_vault_by_name_or_app(
                                                                &id,
                                                            )
                                                        }
                                                    },
                                                    cx,
                                                );
                                            }))
                                            .child(if is_open { "Lock" } else { "Unlock" }),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("btn-fp-dec-{aid_dec}")))
                                            .px_3()
                                            .py(px(6.0))
                                            .rounded(px(6.0))
                                            .bg(rgb(COL_CRIT_BG))
                                            .border_1()
                                            .border_color(rgb(COL_CRIT))
                                            .cursor_pointer()
                                            .text_xs()
                                            .text_color(rgb(COL_CRIT))
                                            .on_click(cx.listener(move |this, _, _window, cx| {
                                                let id = aid_dec.clone();
                                                this.run_vault_op(
                                                    format!("Decrypting & restoring {aname_dec}"),
                                                    move || {
                                                        vault_manager::decrypt_flatpak_app(
                                                            &id, None,
                                                        )
                                                    },
                                                    cx,
                                                );
                                            }))
                                            .child("Decrypt & Remove"),
                                    )
                                }),
                        )
                })
            })
    }
}
