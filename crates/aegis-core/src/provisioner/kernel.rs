use super::files::write_managed;
use super::{ExecutedStep, ProvisionOptions};
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::model::DistroKind;
use anyhow::Result;
use std::path::Path;

pub(super) fn step_kernel_hardening(
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<ExecutedStep> {
    let mut changed = false;

    changed |= write_managed(
        env,
        Path::new(SYSCTL_HARDENING_PATH),
        SYSCTL_HARDENING_CONF,
        0o644,
        opts.dry_run,
    )?;
    changed |= write_managed(
        env,
        Path::new("/etc/systemd/coredump.conf.d/10-disable.conf"),
        COREDUMP_DISABLE_CONF,
        0o644,
        opts.dry_run,
    )?;

    if !opts.dry_run {
        let _ = env.run_privileged("sysctl", &["--system"], false);
        if env.path_exists(Path::new("/etc/wireguard/warp-bypass.sh")) {
            let _ = env.run_privileged("/etc/wireguard/warp-bypass.sh", &["up"], false);
        }
    }

    changed |= stage_kargs(profile, env, opts)?;

    Ok(ExecutedStep {
        id: "kernel-hardening".into(),
        module: "system-updates".into(),
        description: "Apply sysctl hardening, disable coredumps, and stage kernel boot kargs"
            .into(),
        changed: changed || opts.dry_run,
        skipped: false,
        note: None,
    })
}

/// Boot kernel hardening parameters ([`KARGS`]) per distro, for the next boot.
pub(super) fn stage_kargs(
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<bool> {
    let mut changed = false;
    match profile.kind {
        DistroKind::BluefinClassic | DistroKind::FedoraKinoite => {
            if !opts.dry_run {
                let _ = env.run_privileged(
                    "rpm-ostree",
                    &[
                        "kargs",
                        "--append-if-missing=init_on_alloc=1",
                        "--append-if-missing=slab_nomerge",
                    ],
                    false,
                )?;
                changed = true;
            }
        }
        DistroKind::FedoraWorkstation => {
            if !opts.dry_run {
                if env.command_exists("grubby") {
                    let _ = env.run_privileged(
                        "grubby",
                        &["--update-kernel=ALL", "--args=init_on_alloc=1 slab_nomerge"],
                        false,
                    )?;
                    changed = true;
                } else {
                    changed |= append_grub_kargs(env, opts.dry_run)?;
                }
            }
        }
        DistroKind::Ubuntu => {
            changed |= write_managed(
                env,
                Path::new("/etc/default/grub.d/99-aegis-hardening.cfg"),
                "GRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT init_on_alloc=1 slab_nomerge\"\n",
                0o644,
                opts.dry_run,
            )?;
            if !opts.dry_run {
                let _ = env.run_privileged("update-grub", &[], false);
            }
        }
        DistroKind::CachyOs => {
            if env.path_exists(Path::new("/etc/sdboot-manage.conf"))
                || !env.path_exists(Path::new("/etc/default/grub"))
            {
                let cur = env
                    .read_file(Path::new("/etc/sdboot-manage.conf"))
                    .unwrap_or_else(|_| "LINUX_OPTIONS=\"\"\n".into());
                let updated = ensure_kargs_in_option_line(&cur, "LINUX_OPTIONS", &KARGS);
                changed |= write_managed(
                    env,
                    Path::new("/etc/sdboot-manage.conf"),
                    &updated,
                    0o644,
                    opts.dry_run,
                )?;
                if !opts.dry_run && env.command_exists("sdboot-manage") {
                    let _ = env.run_privileged("sdboot-manage", &["gen"], false);
                }
            } else if env.path_exists(Path::new("/etc/default/limine")) {
                let cur = env
                    .read_file(Path::new("/etc/default/limine"))
                    .unwrap_or_default();
                let updated = ensure_kargs_in_option_line(&cur, "KERNEL_CMDLINE[default]", &KARGS);
                changed |= write_managed(
                    env,
                    Path::new("/etc/default/limine"),
                    &updated,
                    0o644,
                    opts.dry_run,
                )?;
            } else {
                changed |= append_grub_kargs(env, opts.dry_run)?;
            }
        }
        DistroKind::Bluefin | DistroKind::Unknown => {
            changed |= write_managed(
                env,
                Path::new("/etc/kernel/cmdline.d/10-aegis-hardening.conf"),
                "init_on_alloc=1 slab_nomerge\n",
                0o644,
                opts.dry_run,
            )?;
        }
    }

    Ok(changed)
}

fn append_grub_kargs(env: &dyn SystemEnv, dry_run: bool) -> Result<bool> {
    let cur = env
        .read_file(Path::new("/etc/default/grub"))
        .unwrap_or_else(|_| "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet\"\n".into());
    let updated = ensure_kargs_in_option_line(&cur, "GRUB_CMDLINE_LINUX_DEFAULT", &KARGS);
    write_managed(
        env,
        Path::new("/etc/default/grub"),
        &updated,
        0o644,
        dry_run,
    )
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

/// Those that [`stage_kargs`] sets.
pub(crate) const KARGS: [&str; 2] = ["init_on_alloc=1", "slab_nomerge"];

pub(super) const SYSCTL_HARDENING_PATH: &str = "/etc/sysctl.d/99-hardening.conf";

pub(super) const SYSCTL_HARDENING_CONF: &str = r#"kernel.yama.ptrace_scope = 1
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
fs.suid_dumpable = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.tcp_syncookies = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
"#;

const COREDUMP_DISABLE_CONF: &str = "[Coredump]\nStorage=none\nProcessSizeMax=0\n";
