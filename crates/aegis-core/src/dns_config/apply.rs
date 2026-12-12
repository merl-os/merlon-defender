use super::{
    DnsMode, DnsSettings, NM_BLOCKY_DNS_CONF, render_blocky_config, render_resolved_dropin,
};
use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use std::path::Path;

/// Applies the requested `DnsSettings` atomically in a SINGLE privileged Polkit/sudo call,
/// ensuring disabling Blocky cleanly transitions DNS to Direct DoT or DHCP without ever breaking internet!
pub fn apply_dns_settings(
    settings: &DnsSettings,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
) -> ActionOutcome {
    apply_dns_settings_with_env(settings, cfg, prefer_pkexec, &RealEnv)
}

pub fn apply_dns_settings_with_env(
    settings: &DnsSettings,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    crate::watch_guard::begin_maintenance_window_with_env(
        30,
        &format!("Aplicando configuración DNS ({})", settings.mode.label()),
        env,
    );
    let action_id = format!("dns-apply-{}", settings.mode.id());

    let blocky_yaml = render_blocky_config(settings, cfg);
    let resolved_dropin = render_resolved_dropin(settings, cfg);

    // If running in non-root sysroot/test mode (`env.root() != "/"`), write directly through `env`
    if env.root() != Path::new("/") {
        if let Err(e) = env.write_file(Path::new("/etc/blocky/config.yml"), &blocky_yaml, 0o644) {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed writing /etc/blocky/config.yml: {e}"),
            };
        }
        match resolved_dropin {
            Some(ref content) => {
                if let Err(e) = env.write_file(
                    Path::new("/etc/systemd/resolved.conf.d/10-blocky.conf"),
                    content,
                    0o644,
                ) {
                    return ActionOutcome {
                        action_id,
                        success: false,
                        message: format!("Failed writing resolved drop-in: {e}"),
                    };
                }
                let _ = env.write_file(
                    Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf"),
                    NM_BLOCKY_DNS_CONF,
                    0o644,
                );
            }
            None => {
                let _ = env.remove_path(Path::new("/etc/systemd/resolved.conf.d/10-blocky.conf"));
                let _ = env.remove_path(Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf"));
            }
        }
        return ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "Applied DNS configuration: {} · {} · {} · filter={}.",
                settings.mode.label(),
                settings.provider.label(),
                settings.protocol.label(),
                settings.filter_level.label()
            ),
        };
    }

    // Live host: build one clean atomic bash script executed in a SINGLE pkexec/sudo prompt!
    let mut script = String::from("set -euo pipefail\n");
    script
        .push_str("mkdir -p /etc/blocky /etc/systemd/resolved.conf.d /etc/NetworkManager/conf.d\n");
    script.push_str("touch /etc/blocky/allowlist.txt\n");
    script.push_str("cat <<'AEGIS_BLOCKY_EOF' > /etc/blocky/config.yml\n");
    script.push_str(&blocky_yaml);
    if !blocky_yaml.ends_with('\n') {
        script.push('\n');
    }
    script.push_str("AEGIS_BLOCKY_EOF\n");
    script.push_str("chmod 0644 /etc/blocky/config.yml\n");

    match resolved_dropin {
        Some(ref content) => {
            script.push_str(
                "cat <<'AEGIS_RESOLVED_EOF' > /etc/systemd/resolved.conf.d/10-blocky.conf\n",
            );
            script.push_str(content);
            if !content.ends_with('\n') {
                script.push('\n');
            }
            script.push_str("AEGIS_RESOLVED_EOF\n");
            script.push_str("chmod 0644 /etc/systemd/resolved.conf.d/10-blocky.conf\n");

            script
                .push_str("cat <<'AEGIS_NM_EOF' > /etc/NetworkManager/conf.d/10-blocky-dns.conf\n");
            script.push_str(NM_BLOCKY_DNS_CONF);
            script.push_str("AEGIS_NM_EOF\n");
            script.push_str("chmod 0644 /etc/NetworkManager/conf.d/10-blocky-dns.conf\n");
        }
        None => {
            script.push_str("rm -f /etc/systemd/resolved.conf.d/10-blocky.conf /etc/NetworkManager/conf.d/10-blocky-dns.conf\n");
        }
    }

    match settings.mode {
        DnsMode::Blocky => {
            script.push_str("systemctl restart blocky.service\n");
            script.push_str("systemctl restart systemd-resolved.service\n");
            script.push_str("systemctl reload NetworkManager.service || true\n");
            // Revert any stale per-interface ISP DNS so all traffic flows through Blocky
            script.push_str("for dev in $(ip -o link show up | awk -F': ' '{print $2}' | grep -vE '^(lo|podman|docker|warp)'); do resolvectl revert \"$dev\" 2>/dev/null || true; done\n");
        }
        DnsMode::DirectDot => {
            script.push_str("systemctl stop blocky.service 2>/dev/null || true\n");
            script.push_str("systemctl restart systemd-resolved.service\n");
            script.push_str("systemctl reload NetworkManager.service || true\n");
            script.push_str("for dev in $(ip -o link show up | awk -F': ' '{print $2}' | grep -vE '^(lo|podman|docker|warp)'); do resolvectl revert \"$dev\" 2>/dev/null || true; done\n");
        }
        DnsMode::SystemDhcp => {
            script.push_str("systemctl stop blocky.service 2>/dev/null || true\n");
            script.push_str("systemctl restart systemd-resolved.service\n");
            script.push_str("systemctl reload NetworkManager.service || true\n");
        }
    }

    match env.run_privileged("bash", &["-c", &script], prefer_pkexec) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "DNS updated: {} · {} · {} · filter={}.",
                settings.mode.label(),
                settings.provider.label(),
                settings.protocol.label(),
                settings.filter_level.label()
            ),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed applying DNS config: {}",
                if o.stderr.trim().is_empty() {
                    format!("exit code {}", o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Privilege elevation failed: {e}"),
        },
    }
}
