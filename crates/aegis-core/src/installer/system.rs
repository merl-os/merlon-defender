use super::{InstallEvent, InstallOptions, InstallStepResult};
use crate::config::AegisConfig;
use crate::env::SystemEnv;
use crate::hardening;
use crate::provisioner::{AegisProvisioner, ProvisionOptions};
use crate::{l10n::tr, trf};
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
        on_event(InstallEvent::Verbose(trf!(
            "[plan] write {path} (wifi.scan-rand-mac-address=yes, wifi.cloned-mac-address=stable, ethernet=preserve)",
            path = hardening::NM_MAC_RAND_PATH
        )));
        return Ok(InstallStepResult {
            id: "system-hardening".into(),
            title: tr("Kernel sysctl hardening + Wi-Fi MAC randomization").into(),
            success: true,
            changed: false,
            skipped: false,
            detail: trf!(
                "{first} and {second} would be written, and sysctl + NetworkManager reloaded (a single elevation).",
                first = hardening::HARDENING_SYSCTL_PATH,
                second = hardening::NM_MAC_RAND_PATH
            ),
        });
    }

    if env.is_container_mode() {
        let s1 = hardening::apply_sysctl_hardening_with_env(opts.prefer_pkexec, env)?;
        let s2 = hardening::set_mac_randomization_with_env(true, opts.prefer_pkexec, env)?;
        for (path, policy) in crate::provisioner::isolation::BROWSER_POLICIES {
            let target = std::path::Path::new(path);
            if !env.path_exists(target) {
                env.write_file(target, policy, 0o644)?;
            }
        }
        return Ok(InstallStepResult {
            id: "system-hardening".into(),
            title: tr("Kernel sysctl hardening + Wi-Fi MAC randomization").into(),
            success: s1.success && s2.success,
            changed: true,
            skipped: false,
            detail: format!("{} {}", s1.message, s2.message),
        });
    }

    let elev = if opts.prefer_pkexec { "pkexec" } else { "sudo" };
    on_event(InstallEvent::Verbose(trf!(
        "$ {command} writing {first} and {second} + sysctl --load + nmcli general reload",
        first = hardening::HARDENING_SYSCTL_PATH,
        second = hardening::NM_MAC_RAND_PATH,
        command = elev
    )));

    let out = crate::system::Request::Harden.submit(opts.prefer_pkexec, env)?;
    for line in out.stdout.lines().filter(|l| !l.trim().is_empty()) {
        on_event(InstallEvent::Verbose(format!("  {line}")));
    }
    Ok(InstallStepResult {
        id: "system-hardening".into(),
        title: tr("Kernel sysctl hardening + Wi-Fi MAC randomization").into(),
        success: out.success,
        changed: out.success,
        skipped: false,
        detail: if out.success {
            trf!(
                "{first} and {second} applied in a single elevation.",
                first = hardening::HARDENING_SYSCTL_PATH,
                second = hardening::NM_MAC_RAND_PATH
            )
        } else {
            trf!(
                "The system hardening could not be applied: {error}",
                error = out
                    .stderr
                    .trim()
                    .lines()
                    .next()
                    .unwrap_or(tr("cancelled or without permissions"))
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
        on_event(InstallEvent::Verbose(
            tr("Applying the system phase with aegis-admin").into(),
        ));
        let out = crate::system::Request::Bootstrap {
            skip_packages: opts.skip_packages,
        }
        .submit(opts.prefer_pkexec, env)?;
        if !out.success {
            let err_line = out
                .stderr
                .trim()
                .lines()
                .last()
                .or_else(|| out.stdout.trim().lines().last())
                .unwrap_or(tr("the provisioning of the system failed"));
            return Ok(InstallStepResult {
                id: "distro-bootstrap".into(),
                title: tr("Full provisioning of the distribution").into(),
                success: false,
                changed: false,
                skipped: false,
                detail: trf!(
                    "Error running the bootstrap with privileges: {error}",
                    error = err_line
                ),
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
    let failures = report.failures();
    let changed_count = report.steps_executed.iter().filter(|s| s.changed).count();
    Ok(InstallStepResult {
        id: "distro-bootstrap".into(),
        title: trf!(
            "Full provisioning of the distribution ({distro})",
            distro = report.distro.label()
        ),
        success: failures.is_empty(),
        changed: changed_count > 0,
        skipped: false,
        detail: if failures.is_empty() {
            trf!(
                "{n} AegisProvisioner steps completed ({changed} with changes){note}.",
                n = report.steps_executed.len(),
                note = if opts.dry_run { " [dry-run]" } else { "" },
                changed = changed_count
            )
        } else {
            trf!(
                "Some things could not be set up. {errors}",
                errors = failures.join(" · ")
            )
        },
    })
}
