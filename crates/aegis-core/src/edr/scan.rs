use super::EdrAlert;
use super::access::{evaluate_access, extract_flatpak_id_from_cgroup};
use super::config::load_edr_config_with_env;
use super::dns::analyze_dns_exfiltration;
use super::heuristics::{evaluate_exec_path, evaluate_persistence_unit, evaluate_shell_dotfile};
use crate::env::SystemEnv;
use std::collections::HashSet;
use std::path::Path;

/// Runs live zero-root user-space EDR heuristics across `/proc`, shell dotfiles,
/// user persistence units, and Blocky DNS logs, honoring `~/.config/aegis/edr.toml`.
pub fn scan_live_heuristics_with_env(env: &dyn SystemEnv) -> Vec<EdrAlert> {
    let cfg = load_edr_config_with_env(env);
    let mut alerts = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let my_pid = std::process::id();
    let home = env.home_dir();
    let home_str = home.to_string_lossy().to_string();

    let push_if_enabled =
        |alert: EdrAlert, alerts: &mut Vec<EdrAlert>, seen: &mut HashSet<String>| {
            if cfg.rule_enabled(&alert.rule_id)
                && !cfg.is_process_ignored(&alert.process_name)
                && seen.insert(alert.id.clone())
            {
                alerts.push(alert);
            }
        };

    // 1. Live `/proc` process & FD scan (AEGIS-EDR-001, 002, 003, 006)
    let need_proc_scan = cfg.rule_cross_vault
        || cfg.rule_wallet_access
        || cfg.rule_fileless_exec
        || cfg.rule_credentials;
    if need_proc_scan && let Ok(proc_entries) = env.list_dir(Path::new("/proc")) {
        for entry in proc_entries {
            let Some(fname) = entry.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(pid) = fname.parse::<u32>() else {
                continue;
            };
            if pid == my_pid {
                continue;
            }

            let proc_dir = Path::new("/proc").join(fname);
            let Ok(exe_path_buf) = env.read_link(&proc_dir.join("exe")) else {
                continue;
            };
            let exe = exe_path_buf.to_string_lossy().to_string();
            let comm = env
                .read_file_trimmed(&proc_dir.join("comm"))
                .unwrap_or_else(|| "unknown".into());

            if cfg.is_process_ignored(&comm) {
                continue;
            }

            if cfg.rule_fileless_exec
                && let Some(alert) = evaluate_exec_path(pid, &comm, &exe)
            {
                push_if_enabled(alert, &mut alerts, &mut seen_ids);
            }

            if cfg.rule_cross_vault || cfg.rule_wallet_access || cfg.rule_credentials {
                let cgroup = env.read_file(&proc_dir.join("cgroup")).unwrap_or_default();
                let owner = std::cell::OnceCell::new();
                let app_dir = home.join(".var/app");
                if let Ok(fds) = env.list_dir(&proc_dir.join("fd")) {
                    for fd_path in fds {
                        if let Ok(target) = env.read_link(&fd_path) {
                            let target_str = target.to_string_lossy();
                            let caller = if target.starts_with(&app_dir) {
                                owner
                                    .get_or_init(|| {
                                        extract_flatpak_id_from_cgroup(&cgroup).or_else(|| {
                                            super::flatpak::private_owner(env, &proc_dir)
                                        })
                                    })
                                    .as_deref()
                            } else {
                                None
                            };
                            if let Some(alert) =
                                evaluate_access(pid, &comm, &exe, caller, &target_str, &home_str)
                            {
                                push_if_enabled(alert, &mut alerts, &mut seen_ids);
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Shell dotfile hijack scan (AEGIS-EDR-004)
    if cfg.rule_shell_hijack {
        for dotfile in [".bashrc", ".bash_profile", ".zshrc", ".profile"] {
            let p = home.join(dotfile);
            if let Ok(content) = env.read_file(&p) {
                let p_str = p.to_string_lossy();
                for alert in evaluate_shell_dotfile(&p_str, &content) {
                    push_if_enabled(alert, &mut alerts, &mut seen_ids);
                }
            }
        }
    }

    // 3. Suspicious user autostart & systemd/user persistence scan (AEGIS-EDR-005)
    if cfg.rule_persistence {
        for dir_rel in [".config/autostart", ".config/systemd/user"] {
            let dir = home.join(dir_rel);
            if let Ok(entries) = env.list_dir(&dir) {
                for p in entries {
                    let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if !(fname.ends_with(".desktop") || fname.ends_with(".service")) {
                        continue;
                    }
                    if let Ok(content) = env.read_file(&p)
                        && let Some(alert) =
                            evaluate_persistence_unit(&p.to_string_lossy(), &content)
                    {
                        push_if_enabled(alert, &mut alerts, &mut seen_ids);
                    }
                }
            }
        }
    }

    // 4. DNS exfiltration / tunneling heuristic via Blocky journal (AEGIS-EDR-007)
    if cfg.rule_dns_exfil
        && env.root() == Path::new("/")
        && let Ok(out) = env.run_cmd(
            "journalctl",
            &[
                "-u",
                "blocky.service",
                "-n",
                "200",
                "--no-pager",
                "-o",
                "short",
            ],
        )
        && out.success
    {
        for alert in analyze_dns_exfiltration(&out.stdout) {
            push_if_enabled(alert, &mut alerts, &mut seen_ids);
        }
    }

    alerts
}
