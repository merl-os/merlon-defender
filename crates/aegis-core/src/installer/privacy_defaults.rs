use super::{InstallEvent, InstallOptions, InstallStepResult};
use crate::env::SystemEnv;
use crate::privacy::{self, PrivacyConfig};
use anyhow::Result;

pub(super) fn configure_privacy_step(
    opts: &InstallOptions,
    env: &dyn SystemEnv,
    on_event: &mut dyn FnMut(InstallEvent),
) -> Result<InstallStepResult> {
    let path = privacy::privacy_config_path_with_env(env);
    let already_exists = env.path_exists(&path);
    let mut cfg = if already_exists {
        privacy::load_privacy_config_with_env(env)
    } else {
        PrivacyConfig::default()
    };

    let mut updated = false;
    if let Some(secs) = opts.clipboard_secs
        && (!already_exists || cfg.clipboard_autoclear_secs == 0)
    {
        cfg.clipboard_autoclear_secs = secs;
        updated = true;
    }
    if let Some(mins) = opts.bluetooth_auto_off_mins
        && (!already_exists || cfg.bluetooth_auto_off_mins == 0)
    {
        cfg.bluetooth_auto_off_mins = mins;
        updated = true;
    }

    if !updated && already_exists {
        on_event(InstallEvent::Verbose(format!(
            "Conservando configuración existente en {} (clipboard={}s, bt_auto_off={}m)",
            path.display(),
            cfg.clipboard_autoclear_secs,
            cfg.bluetooth_auto_off_mins
        )));
        return Ok(InstallStepResult {
            id: "privacy-defaults".into(),
            title: "Privacidad (portapapeles y Bluetooth)".into(),
            success: true,
            changed: false,
            skipped: false,
            detail: format!(
                "Se respeta tu configuración existente en {} (portapapeles={}s, Bluetooth auto-off={}m).",
                path.display(),
                cfg.clipboard_autoclear_secs,
                cfg.bluetooth_auto_off_mins
            ),
        });
    }

    on_event(InstallEvent::Verbose(format!(
        "{} {} -> clipboard_autoclear_secs={}, bluetooth_auto_off_mins={}",
        if opts.dry_run {
            "[plan] escribir"
        } else {
            "Escribiendo"
        },
        path.display(),
        cfg.clipboard_autoclear_secs,
        cfg.bluetooth_auto_off_mins
    )));
    if !opts.dry_run {
        privacy::save_privacy_config_with_env(&cfg, env)?;
    }

    Ok(InstallStepResult {
        id: "privacy-defaults".into(),
        title: "Privacidad (portapapeles y Bluetooth)".into(),
        success: true,
        changed: !opts.dry_run,
        skipped: false,
        detail: format!(
            "{} {} (auto-limpieza portapapeles={}s, Bluetooth auto-off={}m).",
            if opts.dry_run {
                "Se configuraría"
            } else {
                "Configurado"
            },
            path.display(),
            cfg.clipboard_autoclear_secs,
            cfg.bluetooth_auto_off_mins
        ),
    })
}
