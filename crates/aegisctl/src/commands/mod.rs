pub(crate) mod actions;
pub(crate) mod audit;
pub(crate) mod bootstrap;
pub(crate) mod config;
pub(crate) mod desktop_menus;
pub(crate) mod dns;
pub(crate) mod edr;
pub(crate) mod harden;
mod history;
pub(crate) mod install;
pub(crate) mod opensnitch;
pub(crate) mod privacy;
pub(crate) mod services;
pub(crate) mod setup;
pub(crate) mod vault;
pub(crate) mod vpn;
pub(crate) mod wallet;

use crate::cli::{Cli, Commands};
use aegis_core::AegisEngine;
use std::process::ExitCode;

pub(crate) fn run(cli: Cli) -> ExitCode {
    let engine = std::cell::LazyCell::new(AegisEngine::default);
    match cli.command.unwrap_or(Commands::Status {
        json: false,
        root: None,
        container_mode: false,
    }) {
        Commands::Status {
            json,
            root,
            container_mode,
        } => audit::status(json, root, container_mode),
        Commands::Audit {
            shield,
            json,
            markdown,
            output,
        } => audit::audit(&engine, shield, json, markdown, output),
        Commands::Config { action } => config::run(action),
        Commands::History { limit, json } => history::show(limit, json),
        Commands::Actions => actions::actions(&engine),
        Commands::Action { id, pkexec } => actions::action(&engine, id, pkexec),
        Commands::Bios { json } => audit::bios(&engine, json),
        Commands::Activity { limit, json } => audit::activity(&engine, limit, json),
        Commands::Plan { json } => bootstrap::plan(&engine, json),
        Commands::Bootstrap(args) => bootstrap::bootstrap(args),
        Commands::Watch { interval } => audit::watch(&engine, interval),
        Commands::Vault { action } => vault::vault(&engine, action),
        Commands::Wallet { action } => wallet::wallet(&engine, action),
        Commands::Dns { action } => dns::dns(&engine, action),
        Commands::Services {
            scope,
            only,
            search,
            json,
        } => services::services(&engine, scope, only, search, json),
        Commands::Service { action, unit, user } => services::service(action, unit, user),
        Commands::Vpn { action } => vpn::vpn(&engine, action),
        Commands::Opensnitch { action } => opensnitch::opensnitch(&engine, action),
        Commands::Edr { action } => edr::edr(&engine, action),
        Commands::DesktopMenus { action } => desktop_menus::desktop_menus(action),
        Commands::Harden { action } => harden::harden(action),
        Commands::Privacy { action } => privacy::privacy(action),
        Commands::OpenIsolated { file } => desktop_menus::open_isolated(file),
        Commands::Setup(args) => setup::setup(&engine, &args),
        Commands::Install(args) => install::install(args),
        Commands::Uninstall(args) => install::uninstall(args),
    }
}
