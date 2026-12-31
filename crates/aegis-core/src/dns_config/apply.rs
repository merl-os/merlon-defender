use super::{
    DnsApplyScope, DnsChange, DnsFilteringSettings, DnsMode, DnsResolutionSettings, DnsSettings,
    inspect_dns_state_with_env, validate_dns_settings, validate_domain_entry,
};
use crate::choices::{Protection, decide};
use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::{l10n::tr, trf};

/// Validates and applies a complete DNS + Filtering configuration.
pub fn apply_dns_settings(
    settings: &DnsSettings,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
) -> ActionOutcome {
    apply_dns_settings_with_scope_and_env(
        settings,
        DnsApplyScope::Full,
        cfg,
        prefer_pkexec,
        &RealEnv,
    )
}

pub fn apply_dns_settings_with_env(
    settings: &DnsSettings,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    apply_dns_settings_with_scope_and_env(settings, DnsApplyScope::Full, cfg, prefer_pkexec, env)
}

pub fn apply_dns_settings_with_scope(
    settings: &DnsSettings,
    scope: DnsApplyScope,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
) -> ActionOutcome {
    apply_dns_settings_with_scope_and_env(settings, scope, cfg, prefer_pkexec, &RealEnv)
}

pub fn apply_dns_resolution(
    resolution: &DnsResolutionSettings,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
) -> ActionOutcome {
    apply_dns_resolution_with_env(resolution, cfg, prefer_pkexec, &RealEnv)
}

pub fn apply_dns_resolution_with_env(
    resolution: &DnsResolutionSettings,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let current = inspect_dns_state_with_env(cfg, env);
    let merged = DnsSettings {
        resolution: resolution.clone(),
        filtering: current.settings.filtering,
    };
    apply_dns_settings_with_scope_and_env(
        &merged,
        DnsApplyScope::ResolutionOnly,
        cfg,
        prefer_pkexec,
        env,
    )
}

pub fn apply_dns_filtering(
    filtering: &DnsFilteringSettings,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
) -> ActionOutcome {
    apply_dns_filtering_with_env(filtering, cfg, prefer_pkexec, &RealEnv)
}

pub fn apply_dns_filtering_with_env(
    filtering: &DnsFilteringSettings,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let current = inspect_dns_state_with_env(cfg, env);
    let merged = DnsSettings {
        resolution: current.settings.resolution,
        filtering: filtering.clone(),
    };
    apply_dns_settings_with_scope_and_env(
        &merged,
        DnsApplyScope::FilteringOnly,
        cfg,
        prefer_pkexec,
        env,
    )
}

/// Adds a single domain to `/etc/blocky/allowlist.txt` and restarts Blocky without touching networking.
pub fn allow_domain(domain: &str, cfg: &AegisConfig, prefer_pkexec: bool) -> ActionOutcome {
    allow_domain_with_env(domain, cfg, prefer_pkexec, &RealEnv)
}

pub fn allow_domain_with_env(
    domain: &str,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let normalized = match validate_domain_entry(domain) {
        Ok(d) => d,
        Err(msg) => {
            return ActionOutcome {
                action_id: "dns-allow-domain".into(),
                success: false,
                message: msg,
            };
        }
    };
    let mut settings = inspect_dns_state_with_env(cfg, env).settings;
    if settings.filtering.allowlist.contains(&normalized) {
        return ActionOutcome {
            action_id: "dns-allow-domain".into(),
            success: true,
            message: trf!(
                "The domain “{domain}” was already in the allowlist.",
                domain = normalized
            ),
        };
    }
    settings.filtering.allowlist.push(normalized.clone());
    let mut out = apply_dns_settings_with_scope_and_env(
        &settings,
        DnsApplyScope::AllowlistOnly,
        cfg,
        prefer_pkexec,
        env,
    );
    if out.success {
        out.message = trf!(
            "Domain “{domain}” added to the allowed ones, and lists reloaded.",
            domain = normalized
        );
    }
    out
}

pub fn apply_dns_settings_with_scope_and_env(
    settings: &DnsSettings,
    scope: DnsApplyScope,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let action_id = match scope {
        DnsApplyScope::Full => format!("dns-apply-{}", settings.resolution.mode.id()),
        DnsApplyScope::ResolutionOnly => {
            format!("dns-resolution-{}", settings.resolution.mode.id())
        }
        DnsApplyScope::FilteringOnly => "dns-filtering".into(),
        DnsApplyScope::AllowlistOnly => "dns-allowlist".into(),
    };

    if let Err(reason) = validate_dns_settings(settings) {
        return ActionOutcome {
            action_id,
            success: false,
            message: reason,
        };
    }

    let window_msg = match scope {
        DnsApplyScope::FilteringOnly => tr("Applying the DNS filtering in Blocky").to_string(),
        DnsApplyScope::AllowlistOnly => tr("Updating the list of allowed domains").to_string(),
        DnsApplyScope::Full | DnsApplyScope::ResolutionOnly => trf!(
            "Applying the DNS configuration ({mode})",
            mode = settings.resolution.mode.label()
        ),
    };
    crate::watch_guard::begin_maintenance_window_with_env(30, &window_msg, env);

    let change = DnsChange::Settings {
        settings: settings.clone(),
        scope,
    };
    let res = (crate::system::Request::Dns {
        change,
        dns: cfg.blocky_dns_server.clone(),
        api: cfg.blocky_api_addr.clone(),
    })
    .submit(prefer_pkexec, env);
    if matches!(scope, DnsApplyScope::Full | DnsApplyScope::ResolutionOnly)
        && res.as_ref().is_ok_and(|out| out.success)
    {
        let encrypted = settings.resolution.mode != DnsMode::SystemDhcp;
        decide(Protection::Dns, encrypted, env);
    }
    match res {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: match scope {
                DnsApplyScope::FilteringOnly => trf!(
                    "DNS filtering updated · {filtering}.",
                    filtering = settings.filtering.summary_label()
                ),
                DnsApplyScope::AllowlistOnly => tr("List of allowed domains updated.").to_string(),
                DnsApplyScope::ResolutionOnly => trf!(
                    "DNS resolution updated · {mode} · {provider} · {protocol}.",
                    mode = settings.resolution.mode.label(),
                    provider = settings.resolution.upstream.summary_label(),
                    protocol = settings.resolution.protocol.label(),
                ),
                DnsApplyScope::Full => trf!(
                    "DNS updated · {mode} · {resolver} · Filtering: {filtering}.",
                    mode = settings.resolution.mode.label(),
                    resolver = settings.resolution.upstream.summary_label(),
                    filtering = settings.filtering.summary_label()
                ),
            },
        },
        // pkexec reserves this code for a dismissed authentication dialog.
        Ok(o) if prefer_pkexec && o.code == 126 => ActionOutcome {
            action_id,
            success: false,
            message: tr("Change cancelled. The previous configuration is kept.").into(),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: trf!(
                "The DNS update failed. {detail}",
                detail = if o.stderr.trim().is_empty() {
                    trf!("exit code {code}", code = o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: trf!("The change could not be authorized. {error}", error = e),
        },
    }
}
