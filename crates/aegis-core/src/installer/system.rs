use super::{InstallEvent, InstallOptions, InstallStepResult};
use crate::config::AegisConfig;
use crate::env::SystemEnv;
use crate::hardening;
use crate::provisioner::{AegisProvisioner, ProvisionOptions};
use anyhow::Result;

/// Applies both managed kernel `sysctl` hardening and NetworkManager Wi-Fi MAC randomization
/// in a single privileged invocation (1 sudo/Polkit prompt total!).
pub(super) fn apply_system_hardening_step(
    opts: &InstallOptions,
    env: &dyn SystemEnv,
    on_event: &mut dyn FnMut(InstallEvent),
) -> Result<InstallStepResult> {
    if opts.dry_run {
        for spec in hardening::MANAGED_SYSCTLS {
            on_event(InstallEvent::Verbose(format!(
                "[plan] sysctl {} = {}",
                spec.key, spec.recommended
            )));
        }
        on_event(InstallEvent::Verbose(format!(
            "[plan] escribir {} (wifi.scan-rand-mac-address=yes, wifi.cloned-mac-address=stable, ethernet=preserve)",
            hardening::NM_MAC_RAND_PATH
        )));
        return Ok(InstallStepResult {
            id: "system-hardening".into(),
            title: "Hardening sysctl del kernel + MAC randomization Wi-Fi".into(),
            success: true,
            changed: false,
            skipped: false,
            detail: format!(
                "Se escribirían {} y {} y se recargarían sysctl + NetworkManager (1 sola elevación).",
                hardening::HARDENING_SYSCTL_PATH,
                hardening::NM_MAC_RAND_PATH
            ),
        });
    }

    if env.is_container_mode() {
        let s1 = hardening::apply_sysctl_hardening_with_env(opts.prefer_pkexec, env)?;
        let s2 = hardening::set_mac_randomization_with_env(true, opts.prefer_pkexec, env)?;
        return Ok(InstallStepResult {
            id: "system-hardening".into(),
            title: "Hardening sysctl del kernel + MAC randomization Wi-Fi".into(),
            success: s1.success && s2.success,
            changed: true,
            skipped: false,
            detail: format!("{} {}", s1.message, s2.message),
        });
    }

    let elev = if opts.prefer_pkexec { "pkexec" } else { "sudo" };
    on_event(InstallEvent::Verbose(format!(
        "$ {elev} escribiendo {} y {} + sysctl --load + nmcli general reload",
        hardening::HARDENING_SYSCTL_PATH,
        hardening::NM_MAC_RAND_PATH
    )));

    let sysctl_conf = hardening::render_hardening_sysctl_conf();
    let mac_conf = hardening::render_mac_randomization_conf();
    let script = format!(
        "set -euo pipefail\n\
         install -d -m 0755 /etc/sysctl.d /etc/NetworkManager/conf.d\n\
         cat <<'AEGIS_EOF' > {sysctl_path}\n\
         {sysctl_conf}\
         AEGIS_EOF\n\
         chmod 0644 {sysctl_path}\n\
         sysctl --load {sysctl_path}\n\
         cat <<'AEGIS_EOF' > {mac_path}\n\
         {mac_conf}\
         AEGIS_EOF\n\
         chmod 0644 {mac_path}\n\
         nmcli general reload || systemctl reload NetworkManager || true\n",
        sysctl_path = hardening::HARDENING_SYSCTL_PATH,
        mac_path = hardening::NM_MAC_RAND_PATH,
    );

    let out = env.run_privileged("bash", &["-c", &script], opts.prefer_pkexec)?;
    for line in out.stdout.lines().filter(|l| !l.trim().is_empty()) {
        on_event(InstallEvent::Verbose(format!("  {line}")));
    }
    Ok(InstallStepResult {
        id: "system-hardening".into(),
        title: "Hardening sysctl del kernel + MAC randomization Wi-Fi".into(),
        success: out.success,
        changed: out.success,
        skipped: false,
        detail: if out.success {
            format!(
                "Aplicados {} y {} en una sola elevación.",
                hardening::HARDENING_SYSCTL_PATH,
                hardening::NM_MAC_RAND_PATH
            )
        } else {
            format!(
                "Error aplicando hardening de sistema: {}",
                out.stderr
                    .trim()
                    .lines()
                    .next()
                    .unwrap_or("cancelado o sin permisos")
            )
        },
    })
}

pub(super) fn full_distro_bootstrap_step(
    opts: &InstallOptions,
    env: &dyn SystemEnv,
    on_event: &mut dyn FnMut(InstallEvent),
) -> Result<InstallStepResult> {
    let prov_opts = ProvisionOptions {
        dry_run: opts.dry_run,
        container_mode: env.is_container_mode(),
        skip_packages: opts.skip_packages,
        ..Default::default()
    };

    let mut system_steps = Vec::new();
    if !opts.dry_run
        && !env.is_container_mode()
        && env.root() == std::path::Path::new("/")
        && env.uid() != 0
    {
        let aegisctl = crate::sys::system_aegisctl()?;
        let aegisctl_str = aegisctl
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("Ruta de aegisctl no válida"))?;
        // Older helpers do not know --system-only and must fail before touching a home.
        let mut args: Vec<&str> = vec![
            "bootstrap",
            "--system-only",
            "--user",
            &prov_opts.target_user,
            "--json",
        ];
        if opts.skip_packages {
            args.push("--skip-packages");
        }
        let elev = if opts.prefer_pkexec { "pkexec" } else { "sudo" };
        on_event(InstallEvent::Verbose(format!(
            "$ {elev} {aegisctl_str} {}",
            args.join(" ")
        )));

        let out = env.run_privileged(aegisctl_str, &args, opts.prefer_pkexec)?;
        if !out.success {
            let err_line = out
                .stderr
                .trim()
                .lines()
                .last()
                .or_else(|| out.stdout.trim().lines().last())
                .unwrap_or("fallo ejecutando aegisctl bootstrap como root");
            return Ok(InstallStepResult {
                id: "distro-bootstrap".into(),
                title: "Aprovisionamiento completo de distro".into(),
                success: false,
                changed: false,
                skipped: false,
                detail: format!("Error ejecutando bootstrap elevado: {err_line}"),
            });
        }

        let report = serde_json::from_str::<crate::provisioner::ProvisionReport>(&out.stdout)?;
        system_steps = report.steps_executed;
    }

    // Back in the original unprivileged process, using its own home and session.
    let cfg = AegisConfig::load_with_env(env);
    let mut report = AegisProvisioner::bootstrap(&cfg, env, &prov_opts)?;
    system_steps.append(&mut report.steps_executed);
    report.steps_executed = system_steps;
    for st in &report.steps_executed {
        let note = st
            .note
            .as_deref()
            .map(|n| format!(" — {n}"))
            .unwrap_or_default();
        on_event(InstallEvent::Verbose(format!(
            "bootstrap [{}] {}: {}{}",
            st.module, st.id, st.description, note
        )));
    }
    let changed_count = report.steps_executed.iter().filter(|s| s.changed).count();
    Ok(InstallStepResult {
        id: "distro-bootstrap".into(),
        title: format!(
            "Aprovisionamiento completo de distro ({})",
            report.distro.label()
        ),
        success: true,
        changed: changed_count > 0,
        skipped: false,
        detail: format!(
            "Completados {} pasos de AegisProvisioner ({changed_count} con cambios){}.",
            report.steps_executed.len(),
            if opts.dry_run { " [dry-run]" } else { "" }
        ),
    })
}
