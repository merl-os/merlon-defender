use crate::output::{BOLD, DIM, RESET};
use aegis_core::AegisEngine;
use aegis_core::config::AegisConfig;
use aegis_core::env::{ChrootFsEnv, RealEnv, SystemEnv};
use aegis_core::model::ProvisionStatus;
use aegis_core::provisioner::{AegisProvisioner, ProvisionOptions};
use aegis_core::{l10n::tr, trf};
use std::path::PathBuf;
use std::process::ExitCode;

pub(super) fn plan(engine: &AegisEngine, json: bool) -> ExitCode {
    let snap = engine.inspect();
    let steps = engine.provision_plan(&snap);
    if json {
        println!("{}", serde_json::to_string_pretty(&steps).unwrap());
        return ExitCode::SUCCESS;
    }
    println!("{BOLD}Aegis v2 Declarative Provisioning Plan (dry-run):{RESET}\n");
    for st in steps {
        let col = match st.status {
            ProvisionStatus::Applied => "\x1b[32m",
            ProvisionStatus::Pending => "\x1b[33m",
            ProvisionStatus::Manual => "\x1b[36m",
        };
        println!(
            "  {col}[{:^7}]{RESET} {BOLD}{}{RESET} {DIM}({}){RESET}",
            st.status.label(),
            st.title,
            st.module
        );
        println!("            {}", st.summary);
        if let Some(ref note) = st.lesson_note {
            println!("            {DIM}Note: {note}{RESET}");
        }
    }
    ExitCode::SUCCESS
}
#[derive(clap::Args)]
pub(crate) struct BootstrapArgs {
    /// Show planned changes without modifying the system
    #[arg(long)]
    dry_run: bool,
    /// Write configs on filesystem without running systemd/kernel runtime commands (for container integration tests)
    #[arg(long)]
    container_mode: bool,
    /// Skip OS package installation step
    #[arg(long)]
    skip_packages: bool,
    /// Target filesystem root (defaults to `/`)
    #[arg(long)]
    root: Option<PathBuf>,
    /// Only run system steps as root, never the user phase
    #[arg(long)]
    system_only: bool,
    /// Account for system WARP rules. Run again without elevation to set up user files
    #[arg(long)]
    user: Option<String>,
    /// Roll back Aegis-managed configuration files
    #[arg(long)]
    rollback: bool,
    /// Output raw JSON report
    #[arg(long)]
    json: bool,
}

pub(super) fn bootstrap(args: BootstrapArgs) -> ExitCode {
    let BootstrapArgs {
        dry_run,
        container_mode,
        skip_packages,
        system_only,
        root,
        user,
        rollback,
        json,
    } = args;
    let default_opts = ProvisionOptions::default();
    let target_user = user.unwrap_or(default_opts.target_user);
    let opts = ProvisionOptions {
        dry_run,
        container_mode,
        skip_packages,
        target_user: target_user.clone(),
    };

    let res = (|| -> anyhow::Result<_> {
        AegisProvisioner::validate_user(&target_user)?;
        let privileged = aegis_core::provisioner::privileged();
        anyhow::ensure!(
            !system_only || privileged,
            tr("The system phase requires administrator privileges")
        );
        let root = root
            .map(std::fs::canonicalize)
            .transpose()?
            .unwrap_or_else(|| PathBuf::from("/"));
        let live = root == std::path::Path::new("/");
        let env: Box<dyn SystemEnv> = if live && !privileged && !container_mode {
            Box::new(RealEnv)
        } else {
            Box::new(ChrootFsEnv::new(root, container_mode, Some(&target_user)))
        };
        if rollback {
            return AegisProvisioner::rollback(&AegisConfig::default(), env.as_ref(), &opts);
        }
        let cfg = if privileged || !live || dry_run {
            let report = AegisConfig::load_system_report(env.as_ref());
            if let Some(issue) = report.diagnostics.first() {
                anyhow::bail!(trf!("Invalid system configuration. {issue}", issue));
            }
            report.config
        } else {
            AegisConfig::load_with_env(env.as_ref())
        };
        AegisProvisioner::bootstrap(&cfg, env.as_ref(), &opts)
    })();

    match res {
        Ok(rep) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            } else {
                println!(
                    "{BOLD}Aegis Bootstrap ({}) {}{RESET}\n",
                    rep.distro.label(),
                    if rep.dry_run { "[DRY-RUN]" } else { "" }
                );
                for st in &rep.steps_executed {
                    let tag = if !st.failures.is_empty() {
                        "\x1b[31m[ FAIL ]\x1b[0m"
                    } else if st.skipped {
                        "\x1b[90m[ SKIP ]\x1b[0m"
                    } else if st.changed {
                        "\x1b[32m[ DONE ]\x1b[0m"
                    } else {
                        "\x1b[36m[  OK  ]\x1b[0m"
                    };
                    println!("  {tag} {BOLD}{:<18}{RESET} {}", st.id, st.description);
                    if let Some(ref note) = st.note {
                        println!("                      {DIM}{note}{RESET}");
                    }
                    for error in &st.failures {
                        println!("                      {error}");
                    }
                }
            }
            ExitCode::from(u8::from(!rep.failures().is_empty()))
        }
        Err(e) => {
            eprintln!("\x1b[31m[ERR]\x1b[0m Bootstrap failed: {e:#}");
            ExitCode::from(1)
        }
    }
}
