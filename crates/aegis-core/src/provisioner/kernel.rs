use super::files::write_managed;
use super::{Commands, ExecutedStep, ProvisionOptions};
use crate::coredumps;
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::hardening::{HARDENING_SYSCTL_PATH, drop_old_sysctls, render_hardening_sysctl_conf};
use crate::kernel_lsm::{KargsMethod, detect_method};
use crate::model::DistroKind;
use crate::system::Plan;
use anyhow::Result;
use std::path::Path;

pub(super) fn step_kernel_hardening(
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<ExecutedStep> {
    let mut changed = false;
    let mut commands = Commands::new(env);
    let sysctls = render_hardening_sysctl_conf(env);
    for (path, content) in [
        (HARDENING_SYSCTL_PATH, sysctls.as_str()),
        (coredumps::SYSCTL_PATH, coredumps::SYSCTL_CONF),
        (coredumps::CONF_PATH, coredumps::CONF),
    ] {
        changed |= write_managed(env, Path::new(path), content, 0o644, opts.dry_run)?;
    }

    if !opts.dry_run {
        let mut old = Plan::new(env);
        drop_old_sysctls(&mut old)?;
        coredumps::drop_old_conf(&mut old)?;
        old.apply(|| Ok(()), || Ok(()))?;
        for path in [HARDENING_SYSCTL_PATH, coredumps::SYSCTL_PATH] {
            commands.run("sysctl", &["--ignore", "--load", path]);
        }
    }

    changed |= stage_kargs(profile, env, opts, &mut commands)?;

    Ok(ExecutedStep {
        id: "kernel-hardening".into(),
        module: "system-updates".into(),
        description: "Apply sysctl hardening, disable coredumps, and stage kernel boot kargs"
            .into(),
        changed: changed || opts.dry_run,
        skipped: false,
        note: None,
        failures: commands.failures,
    })
}

/// Boot kernel hardening parameters ([`KARGS`]) per distro, for the next boot.
pub(crate) fn stage_kargs(
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
    commands: &mut Commands,
) -> Result<bool> {
    // The option lines are only read by what makes the menu of the boot loader.
    let mut in_line = |path: &str, key: &str, command: &str, args: &[&str]| -> Result<bool> {
        let current = env.read_file(Path::new(path)).unwrap_or_default();
        let updated = ensure_kargs_in_option_line(&current, key, &KARGS);
        let changed = write_managed(env, Path::new(path), &updated, 0o644, opts.dry_run)?;
        if !opts.dry_run {
            commands.run(command, args);
        }
        Ok(changed)
    };
    match profile.kind {
        DistroKind::BluefinClassic | DistroKind::FedoraKinoite => Ok(!opts.dry_run
            && commands.run(
                "rpm-ostree",
                &[
                    "kargs",
                    "--append-if-missing=init_on_alloc=1",
                    "--append-if-missing=slab_nomerge",
                ],
            )),
        DistroKind::FedoraWorkstation => Ok(!opts.dry_run
            && commands.run(
                "grubby",
                &["--update-kernel=ALL", "--args=init_on_alloc=1 slab_nomerge"],
            )),
        DistroKind::Ubuntu => {
            let changed = write_managed(
                env,
                Path::new("/etc/default/grub.d/99-aegis-hardening.cfg"),
                "GRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT init_on_alloc=1 slab_nomerge\"\n",
                0o644,
                opts.dry_run,
            )?;
            if !opts.dry_run {
                commands.run("update-grub", &[]);
            }
            Ok(changed)
        }
        DistroKind::CachyOs => match detect_method(env) {
            Some(KargsMethod::Limine) => in_line(
                "/etc/default/limine",
                "KERNEL_CMDLINE[default]",
                "limine-mkinitcpio",
                &[],
            ),
            Some(KargsMethod::GrubDropIn | KargsMethod::GrubDefault) => in_line(
                "/etc/default/grub",
                "GRUB_CMDLINE_LINUX_DEFAULT",
                "grub-mkconfig",
                &["-o", "/boot/grub/grub.cfg"],
            ),
            _ => in_line(
                "/etc/sdboot-manage.conf",
                "LINUX_OPTIONS",
                "sdboot-manage",
                &["gen"],
            ),
        },
        DistroKind::Bluefin | DistroKind::Unknown => write_managed(
            env,
            Path::new("/etc/kernel/cmdline.d/10-aegis-hardening.conf"),
            "init_on_alloc=1 slab_nomerge\n",
            0o644,
            opts.dry_run,
        ),
    }
}

fn ensure_kargs_in_option_line(content: &str, key: &str, kargs: &[&str]) -> String {
    let mut lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
    let mut found = false;
    for line in &mut lines {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix(&format!("{key}=")) {
            let mut val = rest.trim().trim_matches('"').to_string();
            for k in kargs {
                if !val.split_whitespace().any(|w| w == *k) {
                    if !val.is_empty() {
                        val.push(' ');
                    }
                    val.push_str(k);
                }
            }
            *line = format!("{key}=\"{val}\"");
            found = true;
            break;
        }
    }
    if !found {
        lines.push(format!("{key}=\"{}\"", kargs.join(" ")));
    }
    format!("{}\n", lines.join("\n"))
}

/// Removes boot kernel hardening parameters ([`KARGS`]) per distro, for the next boot.
pub(crate) fn unstage_kargs(
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
    commands: &mut Commands,
) -> Result<bool> {
    let mut from_line = |path: &str, key: &str, command: &str, args: &[&str]| -> Result<bool> {
        let Ok(current) = env.read_file(Path::new(path)) else {
            return Ok(false);
        };
        let updated = remove_kargs_from_option_line(&current, key, &KARGS);
        if updated == current {
            return Ok(false);
        }
        let changed = write_managed(env, Path::new(path), &updated, 0o644, opts.dry_run)?;
        if !opts.dry_run {
            commands.run(command, args);
        }
        Ok(changed)
    };
    match profile.kind {
        DistroKind::BluefinClassic | DistroKind::FedoraKinoite => Ok(!opts.dry_run
            && commands.run(
                "rpm-ostree",
                &[
                    "kargs",
                    "--delete-if-present=init_on_alloc=1",
                    "--delete-if-present=slab_nomerge",
                ],
            )),
        DistroKind::FedoraWorkstation => Ok(!opts.dry_run
            && commands.run(
                "grubby",
                &[
                    "--update-kernel=ALL",
                    "--remove-args=init_on_alloc=1 slab_nomerge",
                ],
            )),
        DistroKind::Ubuntu => {
            let path = Path::new("/etc/default/grub.d/99-aegis-hardening.cfg");
            let existed = env.path_exists(path);
            if existed && !opts.dry_run {
                env.remove_path(path)?;
                commands.run("update-grub", &[]);
            }
            Ok(existed)
        }
        DistroKind::CachyOs => match detect_method(env) {
            Some(KargsMethod::Limine) => from_line(
                "/etc/default/limine",
                "KERNEL_CMDLINE[default]",
                "limine-mkinitcpio",
                &[],
            ),
            Some(KargsMethod::GrubDropIn | KargsMethod::GrubDefault) => from_line(
                "/etc/default/grub",
                "GRUB_CMDLINE_LINUX_DEFAULT",
                "grub-mkconfig",
                &["-o", "/boot/grub/grub.cfg"],
            ),
            _ => from_line(
                "/etc/sdboot-manage.conf",
                "LINUX_OPTIONS",
                "sdboot-manage",
                &["gen"],
            ),
        },
        DistroKind::Bluefin | DistroKind::Unknown => {
            let path = Path::new("/etc/kernel/cmdline.d/10-aegis-hardening.conf");
            let existed = env.path_exists(path);
            if existed && !opts.dry_run {
                env.remove_path(path)?;
            }
            Ok(existed)
        }
    }
}

fn remove_kargs_from_option_line(content: &str, key: &str, kargs: &[&str]) -> String {
    let mut lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
    for line in &mut lines {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix(&format!("{key}=")) {
            let filtered: Vec<&str> = rest
                .trim()
                .trim_matches('"')
                .split_whitespace()
                .filter(|w| !kargs.contains(w))
                .collect();
            *line = format!("{key}=\"{}\"", filtered.join(" "));
            break;
        }
    }
    format!("{}\n", lines.join("\n"))
}

/// Those that [`stage_kargs`] sets.
pub(crate) const KARGS: [&str; 2] = ["init_on_alloc=1", "slab_nomerge"];
