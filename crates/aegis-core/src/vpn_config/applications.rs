use super::paths::{
    flatpak_slice_dropin_dir, flatpak_slice_dropin_path, sin_warp_path, vpnbypass_slice_path,
};
use super::validation::{validate_desktop_filename, validate_flatpak_id};
use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use std::path::PathBuf;

fn render_vpnbypass_slice(slice_name: &str) -> String {
    format!(
        "[Unit]\nDescription=User slice for applications bypassing global VPN ({slice_name})\n\n[Install]\nWantedBy=default.target\n"
    )
}

fn render_sin_warp_script(slice_name: &str) -> String {
    format!(
        "#!/usr/bin/env bash\n# Managed by Aegis VPN Manager — run any command outside global VPN\nset -euo pipefail\nexec systemd-run --user --quiet --slice={slice_name} --scope -- \"$@\"\n"
    )
}

/// Creates the slice of what goes out without the VPN. It has to be there before the tunnel
/// starts: its rules name the control group of the slice.
pub(crate) fn ensure_bypass_slice(cfg: &AegisConfig, env: &dyn SystemEnv) -> anyhow::Result<()> {
    let slice_file = vpnbypass_slice_path(&env.home_dir(), cfg);
    if !env.path_exists(&slice_file) {
        env.write_file(
            &slice_file,
            &render_vpnbypass_slice(&cfg.bypass_slice),
            0o644,
        )?;
    }
    let _ = env.run_cmd("systemctl", &["--user", "daemon-reload"]);
    let _ = env.run_cmd(
        "systemctl",
        &["--user", "enable", "--now", &cfg.bypass_slice],
    );
    Ok(())
}

/// Adds or removes a Flatpak application from the VPN bypass slice (`vpnbypass.slice`).
/// Runs completely in user space — NO root password needed!
pub fn set_flatpak_vpn_bypass(app_id: &str, bypass: bool, cfg: &AegisConfig) -> ActionOutcome {
    set_flatpak_vpn_bypass_with_env(app_id, bypass, cfg, &RealEnv)
}

pub fn set_flatpak_vpn_bypass_with_env(
    app_id: &str,
    bypass: bool,
    cfg: &AegisConfig,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let action_id = if bypass {
        format!("vpn-bypass-add-{app_id}")
    } else {
        format!("vpn-bypass-remove-{app_id}")
    };

    if let Err(msg) = validate_flatpak_id(app_id) {
        return ActionOutcome {
            action_id,
            success: false,
            message: msg,
        };
    }

    let home = env.home_dir();
    let dropin_path = flatpak_slice_dropin_path(&home, app_id);
    let dropin_dir = flatpak_slice_dropin_dir(&home, app_id);

    if bypass {
        // Ensure vpnbypass.slice unit exists
        let slice_file = vpnbypass_slice_path(&home, cfg);
        if !env.path_exists(&slice_file)
            && let Err(e) = env.write_file(
                &slice_file,
                &render_vpnbypass_slice(&cfg.bypass_slice),
                0o644,
            )
        {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed creating {}: {e}", slice_file.display()),
            };
        }

        let content = format!(
            "# Managed by Aegis VPN Manager\n[Scope]\nSlice={}\n",
            cfg.bypass_slice
        );
        if let Err(e) = env.write_file(&dropin_path, &content, 0o644) {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed writing drop-in {}: {e}", dropin_path.display()),
            };
        }

        let _ = env.run_cmd("systemctl", &["--user", "daemon-reload"]);
        let _ = env.run_cmd(
            "systemctl",
            &["--user", "enable", "--now", &cfg.bypass_slice],
        );

        ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "{app_id} added to VPN exceptions ({}). Restart the app if it is already open.",
                cfg.bypass_slice
            ),
        }
    } else {
        if let Err(e) = env.remove_path(&dropin_path) {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed removing drop-in {}: {e}", dropin_path.display()),
            };
        }
        // Clean up empty drop-in directory if nothing else is inside
        if let Ok(items) = env.list_dir(&dropin_dir)
            && items.is_empty()
        {
            let _ = env.remove_path(&dropin_dir);
        }
        let _ = env.run_cmd("systemctl", &["--user", "daemon-reload"]);

        ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "{app_id} removed from VPN exceptions — it will route via global VPN on next launch."
            ),
        }
    }
}

/// Adds or removes a native `.desktop` launcher exception using `sin-warp`.
/// Runs completely in user space — NO root password needed!
pub fn set_desktop_vpn_bypass(
    desktop_file: &str,
    bypass: bool,
    cfg: &AegisConfig,
) -> ActionOutcome {
    set_desktop_vpn_bypass_with_env(desktop_file, bypass, cfg, &RealEnv)
}

pub fn set_desktop_vpn_bypass_with_env(
    desktop_file: &str,
    bypass: bool,
    cfg: &AegisConfig,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let action_id = if bypass {
        format!("vpn-desktop-bypass-add-{desktop_file}")
    } else {
        format!("vpn-desktop-bypass-remove-{desktop_file}")
    };

    let clean_name = match validate_desktop_filename(desktop_file) {
        Ok(n) => n,
        Err(msg) => {
            return ActionOutcome {
                action_id,
                success: false,
                message: msg,
            };
        }
    };

    let home = env.home_dir();
    let user_desktop = home.join(".local/share/applications").join(&clean_name);
    let system_desktop = PathBuf::from("/usr/share/applications").join(&clean_name);

    let source_content = if env.path_exists(&user_desktop) {
        env.read_file(&user_desktop)
    } else if env.path_exists(&system_desktop) {
        env.read_file(&system_desktop)
    } else {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Desktop launcher `{clean_name}` not found in user or system applications."
            ),
        };
    };

    let content = match source_content {
        Ok(c) => c,
        Err(e) => {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed reading `{clean_name}`: {e}"),
            };
        }
    };

    let sin_warp = sin_warp_path(&home);
    let sin_warp_str = sin_warp.to_string_lossy().to_string();

    if bypass {
        // Ensure vpnbypass.slice and sin-warp wrapper exist
        let slice_file = vpnbypass_slice_path(&home, cfg);
        if !env.path_exists(&slice_file) {
            let _ = env.write_file(
                &slice_file,
                &render_vpnbypass_slice(&cfg.bypass_slice),
                0o644,
            );
            let _ = env.run_cmd("systemctl", &["--user", "daemon-reload"]);
            let _ = env.run_cmd(
                "systemctl",
                &["--user", "enable", "--now", &cfg.bypass_slice],
            );
        }
        if !env.path_exists(&sin_warp)
            && let Err(e) =
                env.write_file(&sin_warp, &render_sin_warp_script(&cfg.bypass_slice), 0o755)
        {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed creating {}: {e}", sin_warp.display()),
            };
        }
    }

    let mut out_lines = Vec::new();
    let mut changed = false;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Exec=") {
            let trimmed = rest.trim();
            if bypass {
                if trimmed.contains("/sin-warp ") || trimmed.starts_with("sin-warp ") {
                    out_lines.push(line.to_string());
                } else {
                    out_lines.push(format!("Exec={sin_warp_str} {trimmed}"));
                    changed = true;
                }
            } else {
                let stripped = trimmed
                    .strip_prefix(&format!("{sin_warp_str} "))
                    .or_else(|| trimmed.strip_prefix("/usr/local/bin/sin-warp "))
                    .or_else(|| trimmed.strip_prefix("sin-warp "));
                if let Some(original) = stripped {
                    out_lines.push(format!("Exec={original}"));
                    changed = true;
                } else {
                    out_lines.push(line.to_string());
                }
            }
        } else {
            out_lines.push(line.to_string());
        }
    }

    let mut rendered = out_lines.join("\n");
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }

    if let Err(e) = env.write_file(&user_desktop, &rendered, 0o644) {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed updating {}: {e}", user_desktop.display()),
        };
    }

    ActionOutcome {
        action_id,
        success: true,
        message: if bypass {
            if changed {
                format!("`{clean_name}` will now launch outside the global VPN via `sin-warp`.")
            } else {
                format!("`{clean_name}` is already configured to bypass VPN.")
            }
        } else if changed {
            format!("`{clean_name}` reverted — it will now use the global VPN.")
        } else {
            format!("`{clean_name}` was not bypassing VPN.")
        },
    }
}
