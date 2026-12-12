use crate::shell::ToolView;
use crate::theme::*;
use aegis_core::AegisEngine;
use aegis_core::edr::{self, EdrAlert, EdrConfig, EdrStatus};
use aegis_core::model::ActionOutcome;
use aegis_core::services::{self, ServiceAction, ServiceScope};
use aegis_core::sys;
use gpui::prelude::FluentBuilder;
use gpui::*;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
enum EdrTab {
    ActiveAlerts,
    RulesConfig,
    KernelSensors,
}

fn prompt_process_name() -> Option<String> {
    if sys::command_exists("kdialog") {
        let out = sys::run_cmd(
            "kdialog",
            &[
                "--title",
                "Allowlist Process in Aegis EDR",
                "--inputbox",
                "Enter process name (`comm`) to ignore in EDR heuristics (e.g. backup-tool):",
                "",
            ],
        )
        .ok()?;
        if out.success {
            let v = out.stdout.trim().to_string();
            if !v.is_empty() {
                return Some(v);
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
                "Allowlist Process in Aegis EDR",
                "--text",
                "Enter process name (`comm`) to ignore in EDR heuristics:",
            ],
        )
        .ok()?;
        if out.success {
            let v = out.stdout.trim().to_string();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

/// Embeddable GNOME Libadwaita Dark EDR & Threat Monitor view (CrowdStrike-style layered defense).
/// Displays live threats with 1-click containment, configurable rule toggles, allowlist management,
/// auditd/Tetragon kernel sensor deployment, and a 1-click Purple-Team self-test.
pub struct EdrView {
    engine: Arc<AegisEngine>,
    status: EdrStatus,
    tab: EdrTab,
    refreshing: bool,
    busy: bool,
    status_banner: Option<(bool, String)>,
    last_refresh_label: String,
    _refresh_task: Task<()>,
}

impl EdrView {
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self::with_engine(Arc::new(AegisEngine::default()), cx)
    }

    pub fn with_engine(engine: Arc<AegisEngine>, cx: &mut Context<Self>) -> Self {
        let status = engine.edr_status();
        let refresh_secs = engine.config.refresh_interval_secs.max(30);
        let last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();

        let bg_engine = Arc::clone(&engine);
        let refresh_task = cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(refresh_secs))
                    .await;
                let eng = Arc::clone(&bg_engine);
                let next = cx
                    .background_executor()
                    .spawn(async move { eng.edr_status() })
                    .await;

                let updated = this.update(cx, |view, cx| {
                    view.status = next;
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
            status,
            tab: EdrTab::ActiveAlerts,
            refreshing: false,
            busy: false,
            status_banner: None,
            last_refresh_label,
            _refresh_task: refresh_task,
        }
    }

    fn run_edr_op(
        &mut self,
        label: String,
        op: impl FnOnce() -> Option<ActionOutcome> + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        self.busy = true;
        self.status_banner = Some((true, format!("{label}...")));
        cx.notify();

        let eng = Arc::clone(&self.engine);
        cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            let (outcome, next_st) = cx
                .background_executor()
                .spawn(async move {
                    let out = op();
                    let st = eng.edr_status();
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
                view.status = next_st;
                view.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                cx.notify();
            });
        })
        .detach();
    }

    fn update_config(
        &mut self,
        mutator: impl FnOnce(&mut EdrConfig) + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        let mut next_cfg = self.status.config.clone();
        mutator(&mut next_cfg);
        self.run_edr_op(
            "Saving EDR rule configuration".into(),
            move || Some(edr::save_edr_config(&next_cfg)),
            cx,
        );
    }

    fn render_posture_card(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let st = &self.status;
        let alerts_n = st.recent_alerts.len();
        let (threat_txt, threat_fg, threat_bg) = if alerts_n == 0 {
            ("0 ACTIVE THREATS".to_string(), COL_OK, COL_OK_BG)
        } else {
            (
                format!("{alerts_n} ACTIVE ALERT(S)"),
                COL_CRIT,
                COL_CRIT_BG,
            )
        };

        div()
            .p_5()
            .rounded(px(12.0))
            .bg(rgb(BG_CARD))
            .border_1()
            .border_color(rgb(if alerts_n > 0 {
                COL_CRIT
            } else {
                BORDER_SUBTLE
            }))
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
                                    .flex_wrap()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_base()
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(rgb(TEXT_PRIMARY))
                                            .child("Aegis Layered EDR & Threat Monitor"),
                                    )
                                    .child(render_badge(&threat_txt, threat_fg, threat_bg))
                                    .child(render_badge(
                                        if st.watchd_active {
                                            "LAYER 0 · WATCHD ON"
                                        } else {
                                            "LAYER 0 · WATCHD OFF"
                                        },
                                        if st.watchd_active { COL_OK } else { COL_WARN },
                                        if st.watchd_active {
                                            COL_OK_BG
                                        } else {
                                            COL_WARN_BG
                                        },
                                    )),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(format!(
                                        "{}/7 live rules active · auditd rules: {} · Tetragon eBPF: {} · {} allowlisted process(es)",
                                        st.config.enabled_rule_count(),
                                        if st.auditd_rules_installed { "INSTALLED" } else { "not installed" },
                                        if st.tetragon_active {
                                            if st.tetragon_enforce_sigkill { "ACTIVE (SIGKILL)" } else { "ACTIVE (DETECT)" }
                                        } else if st.tetragon_policy_installed {
                                            "STAGED"
                                        } else {
                                            "not deployed"
                                        },
                                        st.config.ignored_processes.len()
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .id("edr-run-selftest")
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
                                this.run_edr_op(
                                    "Running 7-test Purple-Team live EDR self-test".into(),
                                    || Some(edr::run_edr_purple_self_test()),
                                    cx,
                                );
                            }))
                            .child("Run EDR Self-Test"),
                    ),
            )
            // Kernel LSM strip
            .child(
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
                            .child("Kernel LSMs:"),
                    )
                    .child(render_badge(
                        if st.selinux_enforcing {
                            "SELinux Enforcing"
                        } else {
                            "SELinux Off"
                        },
                        if st.selinux_enforcing { COL_OK } else { COL_WARN },
                        if st.selinux_enforcing {
                            COL_OK_BG
                        } else {
                            COL_WARN_BG
                        },
                    ))
                    .child(render_badge(
                        &format!(
                            "Yama ptrace_scope={}",
                            st.yama_ptrace_scope
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "?".into())
                        ),
                        if st.yama_ptrace_scope.unwrap_or(0) >= 1 {
                            COL_OK
                        } else {
                            COL_WARN
                        },
                        if st.yama_ptrace_scope.unwrap_or(0) >= 1 {
                            COL_OK_BG
                        } else {
                            COL_WARN_BG
                        },
                    ))
                    .child(render_badge(
                        if st.bpf_lsm_available {
                            "BPF LSM Ready"
                        } else {
                            "No BPF LSM"
                        },
                        if st.bpf_lsm_available {
                            ACCENT_BLUE
                        } else {
                            TEXT_MUTED
                        },
                        BG_ELEVATED,
                    ))
                    .child(render_badge(
                        if st.landlock_available {
                            "Landlock Ready"
                        } else {
                            "No Landlock"
                        },
                        if st.landlock_available {
                            ACCENT_BLUE
                        } else {
                            TEXT_MUTED
                        },
                        BG_ELEVATED,
                    )),
            )
    }

    fn render_tabs(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tab_btn = |id: &'static str, label: String, target: EdrTab, cx: &mut Context<Self>| {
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
                "edr-tab-alerts",
                format!("Active Alerts ({})", self.status.recent_alerts.len()),
                EdrTab::ActiveAlerts,
                cx,
            ))
            .child(tab_btn(
                "edr-tab-rules",
                format!(
                    "Detection Rules ({}/7)",
                    self.status.config.enabled_rule_count()
                ),
                EdrTab::RulesConfig,
                cx,
            ))
            .child(tab_btn(
                "edr-tab-sensors",
                "Kernel Sensors (auditd & Tetragon)".into(),
                EdrTab::KernelSensors,
                cx,
            ))
    }

    fn render_alerts_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        if self.status.recent_alerts.is_empty() {
            return div()
                .p_6()
                .rounded(px(12.0))
                .bg(rgb(BG_CARD))
                .border_1()
                .border_color(rgb(COL_OK_BG))
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(render_badge("ALL CLEAR", COL_OK, COL_OK_BG))
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(TEXT_PRIMARY))
                                .child("No suspicious EDR activity detected on this host"),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(TEXT_MUTED))
                        .child("Monitoring cross-vault access, oo7 Master Wallet reads, /dev/shm & memfd execution, shell sudo-hijacks, autostart persistence, SSH/Cloud/Dev credentials, and Blocky DNS exfiltration in real time."),
                )
                .into_any_element();
        }

        div()
            .flex()
            .flex_col()
            .gap_3()
            .children(self.status.recent_alerts.iter().map(|alert: &EdrAlert| {
                let (fg, bg) = severity_colors(alert.severity);
                let pid_opt = alert.pid;
                let proc_name = alert.process_name.clone();

                div()
                    .p_4()
                    .rounded(px(12.0))
                    .bg(rgb(BG_CARD))
                    .border_1()
                    .border_color(rgb(fg))
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .flex_wrap()
                                    .gap_2()
                                    .child(render_badge(&alert.rule_id, fg, bg))
                                    .child(render_badge(
                                        alert.source.label(),
                                        TEXT_MUTED,
                                        BG_ELEVATED,
                                    ))
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(rgb(TEXT_PRIMARY))
                                            .child(alert.summary.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(alert.timestamp.clone()),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(TEXT_MUTED))
                            .child(format!(
                                "{} · Suggested: {}",
                                alert.detail, alert.recommended_action
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .mt_1()
                            .when_some(pid_opt, |row, pid| {
                                row.child(
                                    div()
                                        .id(SharedString::from(format!("edr-kill-{pid}")))
                                        .px_3()
                                        .py(px(5.0))
                                        .rounded(px(8.0))
                                        .bg(rgb(COL_CRIT_BG))
                                        .border_1()
                                        .border_color(rgb(COL_CRIT))
                                        .text_xs()
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(rgb(COL_CRIT))
                                        .cursor_pointer()
                                        .hover(|s| s.bg(rgb(BG_HOVER)))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if this.busy {
                                                return;
                                            }
                                            this.run_edr_op(
                                                format!("Terminating PID {pid} (SIGKILL)"),
                                                move || Some(edr::kill_suspicious_pid(pid)),
                                                cx,
                                            );
                                        }))
                                        .child(format!("Kill PID {pid} (SIGKILL)")),
                                )
                            })
                            .child(
                                div()
                                    .id(SharedString::from(format!("edr-ign-{}", alert.id)))
                                    .px_3()
                                    .py(px(5.0))
                                    .rounded(px(8.0))
                                    .bg(rgb(BG_ELEVATED))
                                    .border_1()
                                    .border_color(rgb(BORDER_SUBTLE))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(BG_HOVER)))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if this.busy {
                                            return;
                                        }
                                        let p = proc_name.clone();
                                        this.run_edr_op(
                                            format!("Allowlisting `{p}` in ~/.config/aegis/edr.toml"),
                                            move || Some(edr::add_ignored_process(&p)),
                                            cx,
                                        );
                                    }))
                                    .child("Allowlist Process"),
                            ),
                    )
            }))
            .into_any_element()
    }

    fn render_rule_toggle(
        &self,
        id: &'static str,
        rule_code: &'static str,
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
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(render_badge(rule_code, ACCENT_BLUE, BG_ELEVATED))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .child(title),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(TEXT_MUTED))
                            .child(desc),
                    ),
            )
            .child(render_badge(
                if enabled { "ENABLED" } else { "DISABLED" },
                if enabled { TEXT_ON_ACCENT } else { TEXT_MUTED },
                if enabled { ACCENT_BLUE } else { BG_ELEVATED },
            ))
    }

    fn render_rules_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let cfg = &self.status.config;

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
                    .gap_2()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT_PRIMARY))
                            .mb_1()
                            .child("Live Detection Rules (Instant User-Space Config — No Root)"),
                    )
                    .child(self.render_rule_toggle(
                        "edr-r1",
                        "AEGIS-EDR-001",
                        "Cross-Vault Access Detection",
                        "Alerts when any process outside an app's Flatpak cgroup opens files inside ~/.var/app/<victim>/.",
                        cfg.rule_cross_vault,
                        cx.listener(|this, _, _, cx| {
                            this.update_config(|c| c.rule_cross_vault = !c.rule_cross_vault, cx);
                        }),
                    ))
                    .child(self.render_rule_toggle(
                        "edr-r2",
                        "AEGIS-EDR-002",
                        "oo7 Master Wallet Protection",
                        "Alerts when any non-Aegis process opens ~/.local/share/aegis/keyrings/.",
                        cfg.rule_wallet_access,
                        cx.listener(|this, _, _, cx| {
                            this.update_config(|c| c.rule_wallet_access = !c.rule_wallet_access, cx);
                        }),
                    ))
                    .child(self.render_rule_toggle(
                        "edr-r3",
                        "AEGIS-EDR-003",
                        "Fileless & Deleted-Dropper Execution",
                        "Detects binaries executing from memfd:, /dev/shm/, or unlinked temp executables.",
                        cfg.rule_fileless_exec,
                        cx.listener(|this, _, _, cx| {
                            this.update_config(|c| c.rule_fileless_exec = !c.rule_fileless_exec, cx);
                        }),
                    ))
                    .child(self.render_rule_toggle(
                        "edr-r4",
                        "AEGIS-EDR-004",
                        "Shell Dotfile & sudo Hijack Detection",
                        "Detects alias sudo=, LD_PRELOAD, curl|sh, base64 payloads, and /dev/tcp in ~/.bashrc / ~/.zshrc / ~/.profile.",
                        cfg.rule_shell_hijack,
                        cx.listener(|this, _, _, cx| {
                            this.update_config(|c| c.rule_shell_hijack = !c.rule_shell_hijack, cx);
                        }),
                    ))
                    .child(self.render_rule_toggle(
                        "edr-r5",
                        "AEGIS-EDR-005",
                        "User Persistence & Autostart Guard",
                        "Detects suspicious payloads in ~/.config/autostart/ and ~/.config/systemd/user/ (paired with watchd FIM).",
                        cfg.rule_persistence,
                        cx.listener(|this, _, _, cx| {
                            this.update_config(|c| c.rule_persistence = !c.rule_persistence, cx);
                        }),
                    ))
                    .child(self.render_rule_toggle(
                        "edr-r6",
                        "AEGIS-EDR-006",
                        "Supply-Chain Credential Theft Guard",
                        "Alerts when unauthorized processes (e.g. build.rs, python3, node, php) open ~/.ssh, ~/.aws, ~/.kube, ~/.cargo, ~/.pypirc, ~/.npmrc.",
                        cfg.rule_credentials,
                        cx.listener(|this, _, _, cx| {
                            this.update_config(|c| c.rule_credentials = !c.rule_credentials, cx);
                        }),
                    ))
                    .child(self.render_rule_toggle(
                        "edr-r7",
                        "AEGIS-EDR-007",
                        "Blocky DNS Exfiltration / Tunneling Heuristic",
                        "Analyzes recent Blocky DNS queries for long high-entropy hex/base64 subdomain exfiltration.",
                        cfg.rule_dns_exfil,
                        cx.listener(|this, _, _, cx| {
                            this.update_config(|c| c.rule_dns_exfil = !c.rule_dns_exfil, cx);
                        }),
                    )),
            )
            // Allowlisted processes card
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
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(TEXT_PRIMARY))
                                            .child("Allowlisted Processes (False-Positive Suppression)"),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(TEXT_MUTED))
                                            .child("Stored in ~/.config/aegis/edr.toml — process names listed here will not trigger heuristic alerts."),
                                    ),
                            )
                            .child(
                                div()
                                    .id("edr-add-ignore")
                                    .px_3()
                                    .py(px(6.0))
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
                                        this.run_edr_op(
                                            "Adding allowlisted process".into(),
                                            || {
                                                let name = prompt_process_name()?;
                                                Some(edr::add_ignored_process(&name))
                                            },
                                            cx,
                                        );
                                    }))
                                    .child("+ Add Process"),
                            ),
                    )
                    .when(cfg.ignored_processes.is_empty(), |d| {
                        d.child(
                            div()
                                .text_xs()
                                .text_color(rgb(TEXT_MUTED))
                                .child("No custom ignored processes configured."),
                        )
                    })
                    .when(!cfg.ignored_processes.is_empty(), |d| {
                        d.child(
                            div()
                                .flex()
                                .flex_wrap()
                                .gap_2()
                                .children(cfg.ignored_processes.iter().map(|proc_name| {
                                    let p = proc_name.clone();
                                    div()
                                        .id(SharedString::from(format!("edr-unign-{p}")))
                                        .px_3()
                                        .py(px(5.0))
                                        .rounded_full()
                                        .bg(rgb(BG_ELEVATED))
                                        .border_1()
                                        .border_color(rgb(BORDER_SUBTLE))
                                        .text_xs()
                                        .text_color(rgb(TEXT_PRIMARY))
                                        .cursor_pointer()
                                        .hover(|s| s.border_color(rgb(COL_CRIT)))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if this.busy {
                                                return;
                                            }
                                            let name = p.clone();
                                            this.run_edr_op(
                                                format!("Removing `{name}` from EDR allowlist"),
                                                move || Some(edr::remove_ignored_process(&name)),
                                                cx,
                                            );
                                        }))
                                        .child(format!("{proc_name}  ✕"))
                                })),
                        )
                    }),
            )
    }

    fn render_sensors_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let st = &self.status;
        let enforce = st.config.tetragon_enforce_sigkill;

        div()
            .flex()
            .flex_col()
            .gap_4()
            // Layer 1: Linux auditd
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
                                            .text_sm()
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(rgb(TEXT_PRIMARY))
                                            .child("Layer 1 — Linux Kernel auditd Rules"),
                                    )
                                    .child(render_badge(
                                        if st.auditd_rules_installed {
                                            "RULES INSTALLED"
                                        } else {
                                            "NOT INSTALLED"
                                        },
                                        if st.auditd_rules_installed {
                                            COL_OK
                                        } else {
                                            COL_WARN
                                        },
                                        if st.auditd_rules_installed {
                                            COL_OK_BG
                                        } else {
                                            COL_WARN_BG
                                        },
                                    )),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child("Lightweight kernel-level audit watches on oo7 wallet, ~/.var/app, ~/.ssh, ~/.aws, ~/.kube, shell dotfiles, autostart, /etc/opensnitchd, /etc/blocky, and ptrace/memfd syscalls."),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .id("edr-install-auditd")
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
                                        this.run_edr_op(
                                            "Installing Aegis EDR auditd rules via Polkit".into(),
                                            || Some(edr::install_auditd_rules(true)),
                                            cx,
                                        );
                                    }))
                                    .child(if st.auditd_rules_installed {
                                        "Update Rules (Polkit)"
                                    } else {
                                        "Install Rules (Polkit)"
                                    }),
                            )
                            .when(st.auditd_rules_installed, |row| {
                                row.child(
                                    div()
                                        .id("edr-remove-auditd")
                                        .px_3()
                                        .py(px(7.0))
                                        .rounded(px(8.0))
                                        .bg(rgb(COL_CRIT_BG))
                                        .border_1()
                                        .border_color(rgb(COL_CRIT))
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(COL_CRIT))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            if this.busy {
                                                return;
                                            }
                                            this.run_edr_op(
                                                "Removing auditd rules via Polkit".into(),
                                                || Some(edr::uninstall_auditd_rules(true)),
                                                cx,
                                            );
                                        }))
                                        .child("Remove"),
                                )
                            }),
                    ),
            )
            // Layer 2: Cilium Tetragon eBPF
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
                                                    .text_sm()
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(rgb(TEXT_PRIMARY))
                                                    .child("Layer 2 — Cilium Tetragon eBPF (CrowdStrike-Grade)"),
                                            )
                                            .child(render_badge(
                                                if st.tetragon_active {
                                                    "ACTIVE"
                                                } else if st.tetragon_policy_installed {
                                                    "POLICY STAGED"
                                                } else {
                                                    "NOT DEPLOYED"
                                                },
                                                if st.tetragon_active {
                                                    COL_OK
                                                } else {
                                                    TEXT_MUTED
                                                },
                                                if st.tetragon_active {
                                                    COL_OK_BG
                                                } else {
                                                    BG_ELEVATED
                                                },
                                            )),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(TEXT_MUTED))
                                            .child("Runs as an immutable Podman Quadlet (`aegis-tetragon.container`) hooking kernel `security_file_open` (oo7 wallet, ~/.ssh, ~/.aws) and `sys_ptrace` via eBPF."),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .id("edr-deploy-tetra")
                                            .px_3()
                                            .py(px(7.0))
                                            .rounded(px(8.0))
                                            .bg(rgb(ACCENT_BLUE))
                                            .text_xs()
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(rgb(TEXT_ON_ACCENT))
                                            .cursor_pointer()
                                            .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if this.busy {
                                                    return;
                                                }
                                                let enf = this.status.config.tetragon_enforce_sigkill;
                                                this.run_edr_op(
                                                    "Deploying Tetragon policy & Quadlet via Polkit".into(),
                                                    move || Some(edr::stage_tetragon_policy(enf, true)),
                                                    cx,
                                                );
                                            }))
                                            .child("Deploy Policy & Quadlet"),
                                    )
                                    .when(st.tetragon_policy_installed, |row| {
                                        let verb = if st.tetragon_active {
                                            ServiceAction::Stop
                                        } else {
                                            ServiceAction::Start
                                        };
                                        row.child(
                                            div()
                                                .id("edr-toggle-tetra-svc")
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
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if this.busy {
                                                        return;
                                                    }
                                                    this.run_edr_op(
                                                        format!("{} aegis-tetragon.service", verb.label()),
                                                        move || {
                                                            Some(services::control_service(
                                                                "aegis-tetragon.service",
                                                                ServiceScope::System,
                                                                verb,
                                                                true,
                                                            ))
                                                        },
                                                        cx,
                                                    );
                                                }))
                                                .child(if st.tetragon_active {
                                                    "Stop Sensor"
                                                } else {
                                                    "Start Sensor"
                                                }),
                                        )
                                    }),
                            ),
                    )
                    .child(self.render_rule_toggle(
                        "edr-tetra-enforce",
                        if enforce { "PREVENT" } else { "DETECT" },
                        "Kernel SIGKILL Enforcement Mode (Tetragon)",
                        "OFF = Detect-Only (alerts only, recommended initially). ON = Kernel sends SIGKILL before unauthorized binary reads oo7 wallet or ~/.ssh.",
                        enforce,
                        cx.listener(|this, _, _, cx| {
                            this.update_config(
                                |c| c.tetragon_enforce_sigkill = !c.tetragon_enforce_sigkill,
                                cx,
                            );
                        }),
                    )),
            )
    }
}

impl ToolView for EdrView {
    fn tool_title(&self) -> String {
        "EDR & Threat Monitor".into()
    }

    fn tool_subtitle(&self) -> String {
        format!(
            "{} active alert(s) · {}/7 rules enabled · auditd={} · Tetragon={}",
            self.status.recent_alerts.len(),
            self.status.config.enabled_rule_count(),
            if self.status.auditd_rules_installed {
                "installed"
            } else {
                "off"
            },
            if self.status.tetragon_active {
                "active"
            } else {
                "off"
            }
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
            let next = cx
                .background_executor()
                .spawn(async move { eng.edr_status() })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.status = next;
                view.last_refresh_label = chrono::Local::now().format("%H:%M:%S").to_string();
                view.refreshing = false;
                cx.notify();
            });
        })
        .detach();
    }
}

impl Render for EdrView {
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
                    "dismiss-edr-banner",
                    cx.listener(|this, _, _, cx| {
                        this.status_banner = None;
                        cx.notify();
                    }),
                ))
            })
            .child(self.render_posture_card(cx))
            .child(self.render_tabs(cx))
            .child(match self.tab {
                EdrTab::ActiveAlerts => self.render_alerts_tab(cx).into_any_element(),
                EdrTab::RulesConfig => self.render_rules_tab(cx).into_any_element(),
                EdrTab::KernelSensors => self.render_sensors_tab(cx).into_any_element(),
            })
    }
}
