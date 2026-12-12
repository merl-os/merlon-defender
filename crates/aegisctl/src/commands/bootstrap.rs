use crate::output::{BOLD, DIM, RESET};
use aegis_core::AegisEngine;
use aegis_core::config::AegisConfig;
use aegis_core::env::{ChrootFsEnv, RealEnv};
use aegis_core::model::ProvisionStatus;
use aegis_core::provisioner::{AegisProvisioner, ProvisionOptions};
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
    /// Target non-root user for user units/helpers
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

    let res = if let Some(root_dir) = root {
        let env = ChrootFsEnv::new(root_dir, container_mode, Some(&target_user));
        let cfg = AegisConfig::load_with_env(&env);
        if rollback {
            AegisProvisioner::rollback(&cfg, &env, &opts)
        } else {
            AegisProvisioner::bootstrap(&cfg, &env, &opts)
        }
    } else if container_mode {
        let env = ChrootFsEnv::new(PathBuf::from("/"), true, Some(&target_user));
        let cfg = AegisConfig::load_with_env(&env);
        if rollback {
            AegisProvisioner::rollback(&cfg, &env, &opts)
        } else {
            AegisProvisioner::bootstrap(&cfg, &env, &opts)
        }
    } else if target_user != "root" {
        let env = ChrootFsEnv::new(PathBuf::from("/"), false, Some(&target_user));
        let cfg = AegisConfig::load_with_env(&env);
        if rollback {
            AegisProvisioner::rollback(&cfg, &env, &opts)
        } else {
            AegisProvisioner::bootstrap(&cfg, &env, &opts)
        }
    } else {
        let env = RealEnv;
        let cfg = AegisConfig::load_with_env(&env);
        if rollback {
            AegisProvisioner::rollback(&cfg, &env, &opts)
        } else {
            AegisProvisioner::bootstrap(&cfg, &env, &opts)
        }
    };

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
                    let tag = if st.skipped {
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
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("\x1b[31m[ERR]\x1b[0m Bootstrap failed: {e:#}");
            ExitCode::from(1)
        }
    }
}
