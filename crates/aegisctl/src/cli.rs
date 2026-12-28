use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "aegisctl",
    version,
    about = "Aegis Security Center CLI — modular Linux security monitoring, audit & control"
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Option<Commands>,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Check layered Aegis configuration
    Config {
        #[command(subcommand)]
        action: crate::commands::config::ConfigCommands,
    },
    /// List recent local operations, newest first
    History {
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Compact security status overview and overall 0-100 score
    Status {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
        /// Optional sysroot path for container/offline inspection
        #[arg(long)]
        root: Option<PathBuf>,
        /// Enable container-mode fallbacks (e.g. sysctl conf fallback)
        #[arg(long)]
        container_mode: bool,
    },
    /// Full security audit across all shields (or a single shield)
    Audit {
        /// Filter by shield ID (e.g. network-dns, firewalls, hardware-firmware, vaults, isolation, system-updates)
        #[arg(long)]
        shield: Option<String>,
        /// Output JSON report
        #[arg(long)]
        json: bool,
        /// Output Markdown report
        #[arg(long)]
        markdown: bool,
        /// Save report to a file path
        #[arg(long, short)]
        output: Option<String>,
    },
    /// List available quick actions across all shields
    Actions,
    /// Execute a quick action by ID (e.g. blocky-pause-5m, warp-toggle, vault-close-all)
    Action {
        /// Action ID from `aegisctl actions`
        id: String,
        /// Use pkexec instead of sudo for privileged actions
        #[arg(long)]
        pkexec: bool,
    },
    /// Inspect BIOS/UEFI info, /sys/class/firmware-attributes, and fwupd HSI checks
    Bios {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Show recent live security activity (Blocky blocks, OpenSnitch rules, Vault access)
    Activity {
        /// Maximum number of events
        #[arg(long, default_value_t = 30)]
        limit: usize,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Preview the v2 declarative provisioning blueprint against this machine
    Plan {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Configure system files as root, or personal settings when run without elevation
    Bootstrap(crate::commands::bootstrap::BootstrapArgs),
    /// Continuously refresh security status in the terminal
    Watch {
        /// Refresh interval in seconds
        #[arg(long, default_value_t = 5)]
        interval: u64,
    },
    /// Manage encrypted Plasma Vaults and Universal Flatpak Vaulting
    Vault {
        #[command(subcommand)]
        action: crate::commands::vault::VaultCommands,
    },
    /// Manage the Aegis oo7 Master Wallet (single Master Password for all vault keys)
    Wallet {
        #[command(subcommand)]
        action: crate::commands::wallet::WalletCommands,
    },
    /// Configure DNS resolution, encrypted protocols (DoH/DoT), upstream providers, and optional domain filtering
    Dns {
        #[command(subcommand)]
        action: crate::commands::dns::DnsCommands,
    },
    /// Configure global VPN (Cloudflare WARP / WireGuard), on/off state, and split-tunnel exceptions
    Vpn {
        #[command(subcommand)]
        action: crate::commands::vpn::VpnCommands,
    },
    /// Configure OpenSnitch outbound application firewall (enable/disable, default action, eBPF, rules)
    Opensnitch {
        #[command(subcommand)]
        action: crate::commands::opensnitch::OpenSnitchCommands,
    },
    /// Layered Linux EDR monitor (live heuristics, auditd kernel rules, and Cilium Tetragon eBPF policies)
    Edr {
        #[command(subcommand)]
        action: crate::commands::edr::EdrCommands,
    },
    /// Manage KDE Dolphin context menus (ServiceMenus) for zero-friction sandboxing & vaulting
    DesktopMenus {
        #[command(subcommand)]
        action: crate::commands::desktop_menus::DesktopMenusCommands,
    },
    /// Managed kernel sysctl hardening, IPv6 leak detection, and NetworkManager MAC randomization
    Harden {
        #[command(subcommand)]
        action: crate::commands::harden::HardenCommands,
    },
    /// Privacy & hardware hygiene controls (clipboard auto-clear and Bluetooth on-demand / auto-off)
    Privacy {
        #[command(subcommand)]
        action: crate::commands::privacy::PrivacyCommands,
    },
    /// Open a document, image, or media file directly inside a Landlock offline viewer (used by Dolphin)
    OpenIsolated {
        /// File path to open read-only inside Landlock without network or $HOME
        file: PathBuf,
    },
    /// Turn on the DNS, the VPN and the sensors you choose, with a single authorization
    Setup(crate::commands::setup::SetupArgs),
    /// Install Aegis (binaries, desktop launchers, watchd, Dolphin menus, privacy, sysctl & optional distro bootstrap)
    Install(crate::commands::install::InstallArgs),
    /// Cleanly uninstall Aegis binaries, launchers, watchd service, and Dolphin menus (preserves encrypted vaults)
    Uninstall(crate::commands::install::UninstallArgs),
    /// View active daemons and boot-enabled services (like Windows services.msc)
    Services {
        /// Scope filter: all, system, or user
        #[arg(long, default_value = "all")]
        scope: String,
        /// State filter: all, active, boot, failed, disabled, security
        #[arg(long, default_value = "all")]
        only: String,
        /// Optional substring search filter on unit name or description
        #[arg(long)]
        search: Option<String>,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Start, stop, restart, enable, or disable a systemd service
    Service {
        /// Action: start, stop, restart, enable, disable, enable-now, disable-now
        action: String,
        /// Systemd unit name (e.g. smb.service, blocky.service, vault-autolockd.service)
        unit: String,
        /// Operate on a user-session service (`systemctl --user`)
        #[arg(long)]
        user: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn command_tree_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn accepts_nested_commands_and_rejects_missing_subcommands() {
        assert!(matches!(
            Cli::try_parse_from(["aegisctl", "vault", "list"])
                .unwrap()
                .command,
            Some(Commands::Vault {
                action: crate::commands::vault::VaultCommands::List
            })
        ));
        assert!(Cli::try_parse_from(["aegisctl", "vault"]).is_err());
    }
}
