use super::{
    OPENSNITCH_CONFIG_PATH, OPENSNITCH_RULES_DIR, OPENSNITCH_SYSTEM_FW_PATH, OpenSnitchLiveState,
    OpenSnitchRuleSummary, RuleKind, parse_opensnitch_settings,
};
use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use std::path::Path;

/// Detects whether this distro uses `opensnitch.service` (Fedora/Arch) or `opensnitchd.service` (Debian/Ubuntu).
pub fn detect_opensnitch_unit(env: &dyn SystemEnv) -> String {
    if env.service_is_active("opensnitch.service", false) {
        return "opensnitch.service".into();
    }
    if env.service_is_active("opensnitchd.service", false) {
        return "opensnitchd.service".into();
    }
    if env.path_exists(Path::new("/usr/lib/systemd/system/opensnitch.service"))
        || env.path_exists(Path::new("/etc/systemd/system/opensnitch.service"))
    {
        return "opensnitch.service".into();
    }
    if env.path_exists(Path::new("/usr/lib/systemd/system/opensnitchd.service"))
        || env.path_exists(Path::new("/lib/systemd/system/opensnitchd.service"))
    {
        return "opensnitchd.service".into();
    }
    "opensnitch.service".into()
}

fn summarize_rule_filename(fname: &str) -> OpenSnitchRuleSummary {
    let lower = fname.to_lowercase();
    let kind = if lower.starts_with("000-") || lower.starts_with("010-") {
        RuleKind::System
    } else if lower.starts_with("deny-") || lower.starts_with("reject-") {
        RuleKind::Deny
    } else {
        RuleKind::Allow
    };

    let stem = fname.trim_end_matches(".json");
    let display_name = stem
        .trim_start_matches("allow-always-simple-")
        .trim_start_matches("deny-always-simple-")
        .trim_start_matches("reject-always-simple-")
        .trim_start_matches("allow-once-simple-")
        .trim_start_matches("deny-once-simple-")
        .replace('-', " ");

    OpenSnitchRuleSummary {
        filename: fname.to_string(),
        display_name,
        kind,
    }
}

/// Inspects live OpenSnitch daemon, UI, settings, WARP exclusion safety, and saved rules.
pub fn inspect_opensnitch_state(cfg: &AegisConfig) -> OpenSnitchLiveState {
    inspect_opensnitch_state_with_env(cfg, &RealEnv)
}

pub fn inspect_opensnitch_state_with_env(
    cfg: &AegisConfig,
    env: &dyn SystemEnv,
) -> OpenSnitchLiveState {
    let service_unit = detect_opensnitch_unit(env);
    let daemon_active = env.service_is_active(&service_unit, false);
    let enabled_at_boot = env
        .run_cmd("systemctl", &["is-enabled", &service_unit])
        .map(|o| {
            let s = o.stdout.trim();
            s == "enabled" || s == "enabled-runtime" || s == "static"
        })
        .unwrap_or(false);

    let ui_running = env.process_runs("opensnitch-ui");

    let config_raw = env.read_file(Path::new(OPENSNITCH_CONFIG_PATH)).ok();
    let config_present = config_raw
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let settings = config_raw
        .as_deref()
        .map(parse_opensnitch_settings)
        .unwrap_or_default();

    let system_fw = env
        .read_file(Path::new(OPENSNITCH_SYSTEM_FW_PATH))
        .unwrap_or_default();
    let (server, port) = crate::vpn_config::inspect_tunnel(env)
        .and_then(|tunnel| tunnel.endpoint_v4())
        .map_or_else(
            || (cfg.warp_endpoint_ip.clone(), cfg.warp_endpoint_port),
            |(address, port)| (address.to_string(), port),
        );
    let warp_exclusion_ok = system_fw.contains(&server) && system_fw.contains(&port.to_string());

    let mut rules = Vec::new();
    if let Ok(entries) = env.list_dir(Path::new(OPENSNITCH_RULES_DIR)) {
        for p in entries {
            if let Some(fname) = p.file_name().and_then(|s| s.to_str())
                && fname.ends_with(".json")
            {
                rules.push(summarize_rule_filename(fname));
            }
        }
    }
    rules.sort_by(|a, b| a.filename.cmp(&b.filename));

    OpenSnitchLiveState {
        service_unit,
        daemon_active,
        enabled_at_boot,
        ui_running,
        config_present,
        warp_exclusion_ok,
        settings,
        rules,
    }
}
