use super::DnsSettings;
use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
/// Valida y aplica los ajustes desde el asistente de administración.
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

    match (crate::system::Request::Dns {
        settings: settings.clone(),
        dns: cfg.blocky_dns_server.clone(),
        api: cfg.blocky_api_addr.clone(),
    })
    .submit(prefer_pkexec, env)
    {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "DNS actualizado · {} · {} · {} · Filtro {}.",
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
                "Falló la actualización del DNS. {}",
                if o.stderr.trim().is_empty() {
                    format!("código de salida {}", o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("No se pudo autorizar el cambio. {e}"),
        },
    }
}
