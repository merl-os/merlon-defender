use crate::output::{BOLD, DIM, RESET};
use aegis_core::env::{ChrootFsEnv, RealEnv};
use aegis_core::{l10n::tr, trf};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(clap::Args)]
pub(crate) struct InstallArgs {
    /// Installation profile: user (no root), recommended (default), or full (entire distro bootstrap)
    #[arg(long, default_value = "recommended")]
    profile: String,
    /// Source directory containing compiled Aegis release binaries (auto-detected if omitted)
    #[arg(long)]
    from_dir: Option<PathBuf>,
    /// Target binary installation directory (defaults to ~/.local/bin)
    #[arg(long)]
    bin_dir: Option<PathBuf>,
    /// Clipboard auto-clear timeout in seconds (0 disables)
    #[arg(long, default_value_t = 30)]
    clipboard: u64,
    /// Bluetooth idle auto-off timeout in minutes (0 disables)
    #[arg(long, default_value_t = 10)]
    bluetooth_auto_off: u64,
    /// Skip KDE Dolphin ServiceMenus installation
    #[arg(long)]
    skip_dolphin_menus: bool,
    /// Skip OS package installation during `full` profile bootstrap
    #[arg(long)]
    skip_packages: bool,
    /// Use Polkit (pkexec) instead of sudo for privileged steps
    #[arg(long)]
    pkexec: bool,
    /// Preview planned installation steps without modifying the system
    #[arg(long)]
    dry_run: bool,
    /// Optional target sysroot (for offline/container install testing)
    #[arg(long)]
    root: Option<PathBuf>,
    /// Container mode (skip live systemctl/sysctl calls)
    #[arg(long)]
    container_mode: bool,
    /// Show detailed file-by-file and command-by-command output in real time
    #[arg(long, short = 'v')]
    verbose: bool,
    /// Suppress step-by-step progress output (only errors)
    #[arg(long, short = 'q')]
    quiet: bool,
    /// Output raw JSON report
    #[arg(long)]
    json: bool,
}

pub(super) fn install(args: InstallArgs) -> ExitCode {
    let InstallArgs {
        profile,
        from_dir,
        bin_dir,
        clipboard,
        bluetooth_auto_off,
        skip_dolphin_menus,
        skip_packages,
        pkexec,
        dry_run,
        root,
        container_mode,
        verbose,
        quiet,
        json,
    } = args;
    use aegis_core::installer::{
        InstallEvent, InstallOptions, InstallProfile, install_aegis_with_progress,
    };
    use std::io::Write;

    let Some(prof) = InstallProfile::parse(&profile) else {
        eprintln!(
            "{}",
            trf!(
                "Unknown profile `{profile}` (use `user`, `recommended` or `full`).",
                profile
            )
        );
        return ExitCode::from(1);
    };

    // Auto-detect source binary directory from current executable when sibling binaries exist
    let resolved_from_dir = from_dir.or_else(|| {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .filter(|d| d.join("aegis-run").is_file() || d.join("aegis-watchd").is_file())
    });

    let opts = InstallOptions {
        profile: prof,
        from_dir: resolved_from_dir,
        bin_dir,
        scripts_dir: None,
        clipboard_secs: Some(clipboard),
        bluetooth_auto_off_mins: Some(bluetooth_auto_off),
        skip_dolphin_menus,
        skip_packages,
        prefer_pkexec: pkexec,
        dry_run,
    };

    if !json && !quiet {
        println!(
            "{BOLD}{}{}{RESET}",
            trf!(
                "Security installer — profile {profile}",
                profile = prof.label()
            ),
            if dry_run { " [DRY-RUN]" } else { "" },
        );
        let _ = std::io::stdout().flush();
    }

    let mut on_event = |ev: InstallEvent| {
        if json || quiet {
            return;
        }
        match ev {
            InstallEvent::StepStart {
                index,
                total,
                title,
            } => {
                println!("\x1b[36m[{index}/{total}]\x1b[0m {BOLD}{title}...{RESET}");
                let _ = std::io::stdout().flush();
            }
            InstallEvent::Verbose(msg) => {
                if verbose {
                    println!("      {DIM}• {msg}{RESET}");
                    let _ = std::io::stdout().flush();
                }
            }
            InstallEvent::StepDone { result, .. } => {
                let tag = if !result.success {
                    "\x1b[31m[ERR]\x1b[0m"
                } else if result.skipped {
                    "\x1b[90m[SKIP]\x1b[0m"
                } else if dry_run {
                    "\x1b[36m[PLAN]\x1b[0m"
                } else {
                    "\x1b[32m[OK]\x1b[0m"
                };
                println!("      {tag} {}", result.detail);
                let _ = std::io::stdout().flush();
            }
        }
    };

    let res = if root.is_some() || container_mode {
        let env = ChrootFsEnv::new(
            root.unwrap_or_else(|| PathBuf::from("/")),
            container_mode,
            None,
        );
        install_aegis_with_progress(&opts, &env, &mut on_event)
    } else {
        install_aegis_with_progress(&opts, &RealEnv, &mut on_event)
    };

    match res {
        Ok(report) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            }
            if report.success {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!(
                "\x1b[31m[ERR]\x1b[0m {}",
                trf!("Error during the installation: {error}", error = e)
            );
            ExitCode::from(1)
        }
    }
}
#[derive(clap::Args)]
pub(crate) struct UninstallArgs {
    /// Target binary directory (defaults to ~/.local/bin)
    #[arg(long)]
    bin_dir: Option<PathBuf>,
    /// Also remove ~/.config/aegis (never deletes encrypted vaults or oo7 keyrings)
    #[arg(long)]
    purge_config: bool,
    /// Also remove system-level hardening files (/etc/sysctl.d/99-aegis-hardening.conf & MAC randomization)
    #[arg(long)]
    with_system: bool,
    /// Use Polkit (pkexec) instead of sudo for privileged steps
    #[arg(long)]
    pkexec: bool,
    /// Preview removal without modifying files
    #[arg(long)]
    dry_run: bool,
    /// Optional target sysroot
    #[arg(long)]
    root: Option<PathBuf>,
    /// Container mode
    #[arg(long)]
    container_mode: bool,
    /// Show detailed file-by-file output in real time
    #[arg(long, short = 'v')]
    verbose: bool,
    /// Suppress step-by-step progress output
    #[arg(long, short = 'q')]
    quiet: bool,
    /// Output raw JSON report
    #[arg(long)]
    json: bool,
}

pub(super) fn uninstall(args: UninstallArgs) -> ExitCode {
    let UninstallArgs {
        bin_dir,
        purge_config,
        with_system,
        pkexec,
        dry_run,
        root,
        container_mode,
        verbose,
        quiet,
        json,
    } = args;
    use aegis_core::installer::{InstallEvent, UninstallOptions, uninstall_aegis_with_progress};
    use std::io::Write;

    let opts = UninstallOptions {
        bin_dir,
        purge_config,
        with_system,
        prefer_pkexec: pkexec,
        dry_run,
    };

    if !json && !quiet {
        println!(
            "{BOLD}{}{}{RESET}",
            tr("Security uninstaller"),
            if dry_run { " [DRY-RUN]" } else { "" }
        );
        let _ = std::io::stdout().flush();
    }

    let mut on_event = |ev: InstallEvent| {
        if json || quiet {
            return;
        }
        match ev {
            InstallEvent::StepStart {
                index,
                total,
                title,
            } => {
                println!("\x1b[36m[{index}/{total}]\x1b[0m {BOLD}{title}...{RESET}");
                let _ = std::io::stdout().flush();
            }
            InstallEvent::Verbose(msg) => {
                if verbose {
                    println!("      {DIM}• {msg}{RESET}");
                    let _ = std::io::stdout().flush();
                }
            }
            InstallEvent::StepDone { result, .. } => {
                let tag = if !result.success {
                    "\x1b[31m[ERR]\x1b[0m"
                } else if dry_run {
                    "\x1b[36m[PLAN]\x1b[0m"
                } else {
                    "\x1b[32m[OK]\x1b[0m"
                };
                println!("      {tag} {}", result.detail);
                let _ = std::io::stdout().flush();
            }
        }
    };

    let res = if root.is_some() || container_mode {
        let env = ChrootFsEnv::new(
            root.unwrap_or_else(|| PathBuf::from("/")),
            container_mode,
            None,
        );
        uninstall_aegis_with_progress(&opts, &env, &mut on_event)
    } else {
        uninstall_aegis_with_progress(&opts, &RealEnv, &mut on_event)
    };

    match res {
        Ok(report) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            }
            if report.success {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!(
                "\x1b[31m[ERR]\x1b[0m {}",
                trf!("Error during the removal: {error}", error = e)
            );
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, Commands};
    use clap::Parser;

    #[test]
    fn install_keeps_profile_and_target_options() {
        let cli = Cli::try_parse_from([
            "aegisctl",
            "install",
            "--profile",
            "user",
            "--root",
            "/tmp/test-root",
            "--dry-run",
        ])
        .unwrap();
        let Some(Commands::Install(args)) = cli.command else {
            panic!("expected install")
        };
        assert_eq!(args.profile, "user");
        assert_eq!(args.root, Some(PathBuf::from("/tmp/test-root")));
        assert!(args.dry_run);
        assert!(!args.pkexec);
    }
}
