use aegis_core::AegisEngine;
use aegis_core::config::AegisConfig;
use aegis_core::env::{ChrootFsEnv, RealEnv};
use aegis_core::model::{ProvisionStatus, Severity, SystemSnapshot};
use aegis_core::provisioner::{AegisProvisioner, ProvisionOptions};
use aegis_core::report;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "aegisctl",
    version,
    about = "Aegis Security Center CLI — modular Linux security monitoring, audit & control"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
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
    /// Provision and harden a Linux distribution from scratch (Fedora Kinoite, Fedora, Ubuntu, CachyOS, Bluefin)
    Bootstrap {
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
    },
    /// Continuously refresh security status in the terminal
    Watch {
        /// Refresh interval in seconds
        #[arg(long, default_value_t = 5)]
        interval: u64,
    },
    /// Manage encrypted Plasma Vaults and Universal Flatpak Vaulting
    Vault {
        #[command(subcommand)]
        action: VaultCommands,
    },
    /// Manage the Aegis oo7 Master Wallet (single Master Password for all vault keys)
    Wallet {
        #[command(subcommand)]
        action: WalletCommands,
    },
    /// Configure Blocky DNS, encrypted DNS protocol (DoH/DoT), upstream provider, and HaGeZi filtering level
    Dns {
        #[command(subcommand)]
        action: DnsCommands,
    },
    /// Configure global VPN (Cloudflare WARP / WireGuard), on/off state, and split-tunnel exceptions
    Vpn {
        #[command(subcommand)]
        action: VpnCommands,
    },
    /// Configure OpenSnitch outbound application firewall (enable/disable, default action, eBPF, rules)
    Opensnitch {
        #[command(subcommand)]
        action: OpenSnitchCommands,
    },
    /// Layered Linux EDR monitor (live heuristics, auditd kernel rules, and Cilium Tetragon eBPF policies)
    Edr {
        #[command(subcommand)]
        action: EdrCommands,
    },
    /// Manage KDE Dolphin context menus (ServiceMenus) for zero-friction sandboxing & vaulting
    DesktopMenus {
        #[command(subcommand)]
        action: DesktopMenusCommands,
    },
    /// Managed kernel sysctl hardening, IPv6 leak detection, and NetworkManager MAC randomization
    Harden {
        #[command(subcommand)]
        action: HardenCommands,
    },
    /// Privacy & hardware hygiene controls (clipboard auto-clear and Bluetooth on-demand / auto-off)
    Privacy {
        #[command(subcommand)]
        action: PrivacyCommands,
    },
    /// Open a document, image, or media file directly inside a Landlock offline viewer (used by Dolphin)
    OpenIsolated {
        /// File path to open read-only inside Landlock without network or $HOME
        file: PathBuf,
    },
    /// Install Aegis (binaries, desktop launchers, watchd, Dolphin menus, privacy, sysctl & optional distro bootstrap)
    Install {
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
    },
    /// Cleanly uninstall Aegis binaries, launchers, watchd service, and Dolphin menus (preserves encrypted vaults)
    Uninstall {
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
    },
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

#[derive(Subcommand)]
enum VaultCommands {
    /// List configured Plasma Vaults and Universal Flatpak Vaulting summary
    List,
    /// List all installed Flatpak apps and their vault encryption status
    Apps {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// List sensitive unprotected Flatpak apps recommended for encryption
    Suggestions {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Dismiss encryption reminders permanently for a Flatpak app (or reset dismissed reminders)
    Dismiss {
        /// Flatpak application ID to silence (omit when using --reset-all)
        app_id: Option<String>,
        /// Re-enable reminders for the given app_id
        #[arg(long)]
        reset: bool,
        /// Re-enable reminders for all previously dismissed apps
        #[arg(long)]
        reset_all: bool,
    },
    /// Encrypt any installed Flatpak app into a dedicated direct-mount gocryptfs vault (~/.var/app/<app_id>)
    Encrypt {
        /// Flatpak application ID (e.g. org.mozilla.firefox, org.telegram.desktop, com.valvesoftware.Steam)
        app_id: String,
        /// Read vault password from stdin instead of prompting via GUI dialog
        #[arg(long)]
        password_stdin: bool,
    },
    /// Safely decrypt and restore a direct-vaulted Flatpak app back to a normal directory
    Decrypt {
        /// Flatpak application ID (e.g. org.telegram.desktop)
        app_id: String,
        /// Read vault password from stdin instead of prompting via GUI dialog
        #[arg(long)]
        password_stdin: bool,
    },
    /// Create a new standalone folder vault in ~/Vaults/<name> (prompts via kdialog)
    Create {
        /// Vault name (e.g. Documents, Work)
        name: String,
    },
    /// Open a vault (by vault name or Flatpak App ID) via oo7 Master Wallet or KDE Plasma Vault D-Bus
    Open {
        /// Vault name or Flatpak App ID (e.g. org.mozilla.firefox)
        name: String,
        /// Read Master Password from stdin instead of GUI dialog
        #[arg(long)]
        password_stdin: bool,
    },
    /// Close a vault (by vault name or Flatpak App ID) via KDE Plasma Vault D-Bus
    Close {
        /// Vault name or Flatpak App ID (e.g. org.mozilla.firefox)
        name: String,
    },
}

#[derive(Subcommand)]
enum WalletCommands {
    /// Show Aegis oo7 Master Wallet status and enrolled vaults
    Status {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Initialize the Aegis oo7 Master Wallet with ONE Master Password
    Init {
        /// Read Master Password from stdin instead of GUI dialog
        #[arg(long)]
        password_stdin: bool,
    },
    /// Change the Master Password (re-encrypts all vault keys inside oo7 atomically)
    ChangePassword,
    /// Verify Master Password and list all vault IDs stored in the oo7 keyring
    List {
        /// Read Master Password from stdin instead of GUI dialog
        #[arg(long)]
        password_stdin: bool,
    },
    /// Enroll an existing vault's password into the oo7 Master Wallet
    Enroll {
        /// Vault name (e.g. Privado) or Flatpak App ID (e.g. org.mozilla.firefox)
        vault_id: String,
    },
}

#[derive(Subcommand)]
enum DnsCommands {
    /// Inspect live Blocky / systemd-resolved DNS mode, protocol, provider, and filter level
    Status {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Enable, disable (safely switching to Direct DoT), pause, or resume Blocky DNS
    Blocky {
        /// Action: on | off | pause | resume
        action: String,
    },
    /// Configure DNS mode, protocol (DoH/DoT), provider, and HaGeZi filtering level
    Set {
        /// Mode: blocky | direct-dot | dhcp
        #[arg(long)]
        mode: Option<String>,
        /// Upstream protocol (Blocky): doh-dot | doh | dot
        #[arg(long)]
        protocol: Option<String>,
        /// Provider: quad9-dns4eu | quad9 | dns4eu | cloudflare-security | cloudflare | digitale-gesellschaft | adguard
        #[arg(long)]
        provider: Option<String>,
        /// Blocky HaGeZi filter level: off | security | light | normal | pro | pro-plus | ultimate
        #[arg(long)]
        filter: Option<String>,
        /// Hide queried domain names in Blocky logs (true | false)
        #[arg(long)]
        privacy_logs: Option<bool>,
        /// Preview generated Blocky & systemd-resolved configs without applying
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum VpnCommands {
    /// Inspect live global VPN status, boot policy, and active split-tunnel exceptions
    Status {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Connect the global VPN immediately
    On,
    /// Disconnect the global VPN immediately
    Off,
    /// Set global VPN policy: global (always on at boot) | on-demand (manual) | disabled
    Mode {
        /// Policy: global | on-demand | disabled
        policy: String,
    },
    /// List Flatpak app exceptions, native .desktop exceptions, IP/CIDR bypasses, and live bypassed processes
    Exceptions {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Add or remove a Flatpak app from VPN bypass (vpnbypass.slice — no root needed)
    BypassApp {
        /// Flatpak application ID (e.g. org.qbittorrent.qBittorrent, com.valvesoftware.Steam)
        app_id: String,
        /// Remove exception so the app routes through the global VPN again
        #[arg(long)]
        remove: bool,
    },
    /// Add or remove a native .desktop launcher from VPN bypass via sin-warp (no root needed)
    BypassDesktop {
        /// Desktop launcher filename (e.g. rquickshare.desktop)
        desktop_file: String,
        /// Remove exception so the launcher uses the global VPN again
        #[arg(long)]
        remove: bool,
    },
    /// Add or remove a destination IPv4 / CIDR subnet from VPN bypass (nftables fwmark 0xca6c)
    BypassIp {
        /// IPv4 address or CIDR subnet (e.g. 1.2.3.4 or 185.76.11.0/24)
        cidr: String,
        /// Optional comment label describing this exception
        #[arg(long, default_value = "")]
        label: String,
        /// Remove exception so traffic to this destination routes through the global VPN again
        #[arg(long)]
        remove: bool,
    },
}

#[derive(Subcommand)]
enum OpenSnitchCommands {
    /// Inspect OpenSnitch daemon, UI, general settings, WARP safety check, and rule counts
    Status {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Start OpenSnitch daemon immediately
    On,
    /// Stop OpenSnitch daemon immediately
    Off,
    /// Restart OpenSnitch daemon
    Restart,
    /// Enable OpenSnitch at boot (and start immediately)
    BootOn,
    /// Disable OpenSnitch at boot (keeps current running state unless `--stop` is passed)
    BootOff {
        /// Also stop the daemon immediately
        #[arg(long)]
        stop: bool,
    },
    /// Configure OpenSnitch general settings in /etc/opensnitchd/default-config.json
    Set {
        /// Default action: deny | allow | reject
        #[arg(long)]
        default_action: Option<String>,
        /// Default duration: once | until-restart | always
        #[arg(long)]
        duration: Option<String>,
        /// Process monitor method: ebpf | proc | audit
        #[arg(long)]
        monitor: Option<String>,
        /// Firewall backend: nftables | iptables
        #[arg(long)]
        backend: Option<String>,
        /// Intercept connections with unknown PID (true | false)
        #[arg(long)]
        intercept_unknown: Option<bool>,
        /// Allow packets on NFQUEUE overflow so internet never stalls (true | false)
        #[arg(long)]
        queue_bypass: Option<bool>,
        /// Verify binary SHA256 checksums for saved rules (true | false)
        #[arg(long)]
        checksums: Option<bool>,
        /// Flush existing connections on daemon startup (true | false)
        #[arg(long)]
        flush_on_start: Option<bool>,
        /// Log verbosity: debug | info | important | warning | error
        #[arg(long)]
        log_level: Option<String>,
        /// Preview merged /etc/opensnitchd/default-config.json without applying
        #[arg(long)]
        dry_run: bool,
    },
    /// List saved OpenSnitch rules in /etc/opensnitchd/rules/
    Rules {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Delete a saved OpenSnitch rule file by filename (e.g. allow-always-simple-...)
    DeleteRule {
        /// Rule filename ending in .json
        filename: String,
    },
}

#[derive(Subcommand)]
enum EdrCommands {
    /// Show layered EDR posture (live heuristics, auditd, Tetragon eBPF, SELinux, Yama, BPF LSM)
    Status {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Scan and print active suspicious-activity alerts (cross-vault, wallet, fileless, Tetragon)
    Alerts {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Print recommended /etc/audit/rules.d/99-aegis-edr.rules without modifying the system
    RenderAuditd,
    /// Print Cilium Tetragon TracingPolicy YAML (Detect-only by default, or --enforce for kernel SIGKILL)
    RenderTetragon {
        /// Enable kernel-level SIGKILL blocking in the generated TracingPolicy
        #[arg(long)]
        enforce: bool,
    },
    /// Print Podman Quadlet unit for running Cilium Tetragon on Fedora Kinoite / Atomic
    RenderQuadlet,
    /// Install and load /etc/audit/rules.d/99-aegis-edr.rules via sudo/Polkit
    InstallAuditd,
    /// Remove /etc/audit/rules.d/99-aegis-edr.rules and reload augenrules
    UninstallAuditd,
    /// Stage Cilium Tetragon TracingPolicy & Podman Quadlet (`--enforce` enables kernel SIGKILL)
    StageTetragon {
        #[arg(long)]
        enforce: bool,
    },
    /// Allowlist a process name in ~/.config/aegis/edr.toml to suppress false positives
    Ignore {
        process: String,
        #[arg(long)]
        remove: bool,
    },
    /// Run the live 7-test Purple-Team EDR self-test suite
    SelfTest,
}

#[derive(Subcommand)]
enum DesktopMenusCommands {
    /// Check installation status of KDE Dolphin ServiceMenus
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Install KDE Dolphin context menus into ~/.local/share/kio/servicemenus/
    Install,
    /// Remove Aegis KDE Dolphin context menus
    Uninstall,
}

#[derive(Subcommand)]
enum HardenCommands {
    /// Inspect managed kernel sysctl profile, IPv6 VPN leak state, and MAC randomization
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Print the generated /etc/sysctl.d/99-aegis-hardening.conf without modifying the system
    RenderSysctl,
    /// Install and apply /etc/sysctl.d/99-aegis-hardening.conf via sudo or Polkit
    Apply {
        #[arg(long)]
        pkexec: bool,
    },
    /// Check for IPv6 routes leaking outside the active VPN tunnel
    Ipv6Check {
        #[arg(long)]
        json: bool,
    },
    /// Enable or disable NetworkManager Wi-Fi MAC randomization (preserves Ethernet LAN MAC)
    MacRandomization {
        /// Target state: on or off
        state: String,
        #[arg(long)]
        pkexec: bool,
    },
}

#[derive(Subcommand)]
enum PrivacyCommands {
    /// Show clipboard auto-clear and Bluetooth on-demand / auto-off settings and live state
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Set clipboard auto-clear timeout in seconds (e.g. 30; 0 disables)
    Clipboard {
        seconds: u64,
    },
    /// Immediately wipe clipboard contents and KDE Klipper history
    ClearClipboard,
    /// Power Bluetooth on or off on demand (`on` | `off`)
    Bluetooth {
        state: String,
    },
    /// Automatically power off Bluetooth after N minutes with 0 connected devices (0 disables)
    BluetoothAutoOff {
        minutes: u64,
    },
}

fn color_for(sev: Severity) -> &'static str {
    match sev {
        Severity::Ok => "\x1b[32m",
        Severity::Warn => "\x1b[33m",
        Severity::Critical => "\x1b[31m",
        Severity::Unknown | Severity::Error | Severity::NotApplicable => "\x1b[90m",
    }
}

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";

fn exit_code_for(sev: Severity) -> ExitCode {
    match sev {
        Severity::Critical => ExitCode::from(2),
        Severity::Warn => ExitCode::from(1),
        Severity::Ok => ExitCode::SUCCESS,
        Severity::Unknown | Severity::Error | Severity::NotApplicable => ExitCode::from(3),
    }
}

fn print_status(snap: &SystemSnapshot) {
    let col = color_for(snap.overall_status);
    println!(
        "{BOLD}{}{RESET}  {DIM}({} · {} · {} · fw:{} · mac:{} · kernel {}){RESET}",
        snap.distro_name,
        snap.platform.hostname,
        snap.platform.distro_kind.label(),
        snap.platform.os_pretty,
        snap.platform.inbound_firewall.label(),
        snap.platform.mac_system.label(),
        snap.platform.kernel
    );
    println!(
        "Overall Health: {col}{BOLD}{} [{}]{RESET}\n",
        aegis_core::model::score_label(snap.overall_score),
        snap.overall_status.label()
    );

    let c = &snap.coverage;
    println!("Coverage: {}/{} checks ({} unknown, {} errors, {} N/A)",
        c.evaluated, c.applicable(), c.unknown, c.errors, c.not_applicable);
    for s in &snap.shields {
        let sc = color_for(s.status);
        let ok_cnt = s.checks.iter().filter(|c| c.status == Severity::Ok).count();
        let warn_cnt = s.checks.iter().filter(|c| c.status == Severity::Warn).count();
        let crit_cnt = s.checks.iter().filter(|c| c.status == Severity::Critical).count();
        println!(
            "  {sc}[{:^8}]{RESET} {BOLD}{:<20}{RESET} {:>7}  {DIM}({} ok, {} warn, {} crit){RESET}",
            s.status.label(),
            s.name,
            aegis_core::model::score_label(s.score),
            ok_cnt,
            warn_cnt,
            crit_cnt
        );
    }
}

fn print_audit(snap: &SystemSnapshot, filter: Option<&str>) {
    print_status(snap);
    println!();
    for s in &snap.shields {
        if let Some(f) = filter {
            if s.id != f {
                continue;
            }
        }
        let sc = color_for(s.status);
        println!(
            "{BOLD}=== {} ({}) — {sc}{} [{}]{RESET}{BOLD} ==={RESET}",
            s.name,
            s.id,
            aegis_core::model::score_label(s.score),
            s.status.label()
        );
        for c in &s.checks {
            let cc = color_for(c.status);
            println!("  {cc}[{:^8}]{RESET} {BOLD}{}{RESET}: {}", c.status.label(), c.title, c.detail);
            if let Some(ref rem) = c.remediation {
                println!("             {DIM}-> Fix: {rem}{RESET}");
            }
        }
        println!();
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let engine = AegisEngine::default();

    match cli.command.unwrap_or(Commands::Status {
        json: false,
        root: None,
        container_mode: false,
    }) {
        Commands::Status {
            json,
            root,
            container_mode,
        } => {
            let snap = if root.is_some() || container_mode {
                let root_dir = root.unwrap_or_else(|| PathBuf::from("/"));
                let env = ChrootFsEnv::new(root_dir, container_mode, None);
                let cfg = AegisConfig::load_with_env(&env);
                AegisEngine::new(cfg).inspect_with_env(&env)
            } else {
                engine.inspect()
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&snap).unwrap());
            } else {
                print_status(&snap);
            }
            exit_code_for(snap.overall_status)
        }
        Commands::Audit {
            shield,
            json,
            markdown,
            output,
        } => {
            let mut snap = engine.inspect();
            if let Some(ref filter) = shield {
                snap.shields.retain(|s| s.id == *filter);
            }

            let rendered = if json {
                Some(serde_json::to_string_pretty(&snap).unwrap())
            } else if markdown {
                let bios = engine.inspect_bios();
                Some(report::to_markdown(&snap, Some(&bios)))
            } else {
                None
            };

            if let Some(path) = output {
                let text = rendered.unwrap_or_else(|| {
                    let bios = engine.inspect_bios();
                    report::to_markdown(&snap, Some(&bios))
                });
                if let Err(e) = std::fs::write(&path, text) {
                    eprintln!("Failed to write report to {path}: {e}");
                    return ExitCode::from(1);
                }
                println!("Report saved to {path}");
            } else if let Some(text) = rendered {
                println!("{text}");
            } else {
                print_audit(&snap, shield.as_deref());
            }

            exit_code_for(snap.overall_status)
        }
        Commands::Actions => {
            println!("{BOLD}Available Quick Actions:{RESET}\n");
            for a in engine.list_actions() {
                let priv_tag = if a.requires_root { " [root]" } else { "" };
                println!(
                    "  {BOLD}{:<24}{RESET} {DIM}({}){RESET}{} — {}",
                    a.id, a.shield_id, priv_tag, a.description
                );
            }
            ExitCode::SUCCESS
        }
        Commands::Action { id, pkexec } => {
            let outcome = engine.execute_action(&id, pkexec);
            if outcome.success {
                println!("\x1b[32m[OK]\x1b[0m {}", outcome.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", outcome.message);
                ExitCode::from(1)
            }
        }
        Commands::Bios { json } => {
            let report = engine.inspect_bios();
            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
                return ExitCode::SUCCESS;
            }
            println!("{BOLD}Hardware & UEFI / BIOS Security{RESET}");
            println!("  Board:       {} {}", report.board_vendor, report.board_name);
            println!("  BIOS:        {} {} ({})", report.bios_vendor, report.bios_version, report.bios_date);
            println!(
                "  Secure Boot: {} (Setup Mode: {})",
                if report.secure_boot_enabled { "\x1b[32mENABLED\x1b[0m" } else { "\x1b[31mDISABLED\x1b[0m" },
                report.setup_mode
            );
            println!(
                "  OS-to-BIOS:  {}",
                if report.firmware_attributes_supported {
                    format!("\x1b[32mSupported\x1b[0m ({} attributes)", report.firmware_attributes.len())
                } else {
                    "\x1b[90mNot exposed by this motherboard (read-only HSI mode)\x1b[0m".into()
                }
            );
            if let Some(ref s) = report.hsi_summary {
                println!("  fwupd HSI:   {s}");
            }
            if !report.hsi_items.is_empty() {
                println!("\n{BOLD}fwupd Host Security Attributes:{RESET}");
                for item in &report.hsi_items {
                    let c = color_for(item.status);
                    println!("  {c}[{:^8}]{RESET} {:<40} {DIM}{}{RESET}", item.status.label(), item.title, item.detail);
                }
            }
            if !report.firmware_attributes.is_empty() {
                println!("\n{BOLD}Firmware Attributes (/sys/class/firmware-attributes):{RESET}");
                for a in &report.firmware_attributes {
                    println!("  {}/{}: {} {DIM}({}){RESET}", a.driver, a.name, a.current_value, a.possible_values.as_deref().unwrap_or("-"));
                }
            }
            ExitCode::SUCCESS
        }
        Commands::Activity { limit, json } => {
            let events = engine.collect_activity(limit);
            if json {
                println!("{}", serde_json::to_string_pretty(&events).unwrap());
                return ExitCode::SUCCESS;
            }
            println!("{BOLD}Live Security Activity ({} events):{RESET}\n", events.len());
            for ev in events {
                let c = color_for(ev.severity);
                println!(
                    "  {DIM}{:<8}{RESET} {c}[{:^10}]{RESET} {} {DIM}— {}{RESET}",
                    ev.timestamp,
                    ev.source.label(),
                    ev.summary,
                    ev.detail
                );
            }
            ExitCode::SUCCESS
        }
        Commands::Plan { json } => {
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
                println!("  {col}[{:^7}]{RESET} {BOLD}{}{RESET} {DIM}({}){RESET}", st.status.label(), st.title, st.module);
                println!("            {}", st.summary);
                if let Some(ref note) = st.lesson_note {
                    println!("            {DIM}Note: {note}{RESET}");
                }
            }
            ExitCode::SUCCESS
        }
        Commands::Bootstrap {
            dry_run,
            container_mode,
            skip_packages,
            root,
            user,
            rollback,
            json,
        } => {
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
                if rollback {
                    AegisProvisioner::rollback(&engine.config, &env, &opts)
                } else {
                    AegisProvisioner::bootstrap(&engine.config, &env, &opts)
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
        Commands::Watch { interval } => {
            loop {
                print!("\x1b[2J\x1b[H");
                let snap = engine.inspect();
                print_status(&snap);
                println!("\n{DIM}Refreshing every {interval}s (Ctrl+C to exit)...{RESET}");
                thread::sleep(Duration::from_secs(interval.max(1)));
            }
        }
        Commands::Vault { action } => match action {
            VaultCommands::List => {
                if let Some(st) = aegis_core::shields::vaults::load_vault_state(&engine.config) {
                    println!(
                        "{BOLD}Configured Encrypted Vaults ({} total, {} open, auto-lock {}):{RESET}\n",
                        st.vaults.len(),
                        st.open_count,
                        if st.autolock_enabled { "ON" } else { "PAUSED" }
                    );
                    for v in &st.vaults {
                        let tag = if v.open {
                            format!("\x1b[32mOPEN\x1b[0m ({} app(s))", v.apps.len())
                        } else {
                            format!("\x1b[36mLOCKED\x1b[0m ({})", v.backend)
                        };
                        println!("  {BOLD}{:<28}{RESET} [{tag}] {DIM}{}{RESET}", v.name, v.mount_point);
                    }
                }
                let fp_apps = engine.flatpak_vault_apps();
                if !fp_apps.is_empty() {
                    use aegis_core::vault_manager::FlatpakVaultMode;
                    let direct_cnt = fp_apps
                        .iter()
                        .filter(|a| matches!(a.mode, FlatpakVaultMode::DirectVault))
                        .count();
                    let unprot_cnt = fp_apps.len().saturating_sub(direct_cnt);
                    println!(
                        "\n{BOLD}Universal Flatpak Vaulting:{RESET} {} app(s) installed · \x1b[32m{} encrypted\x1b[0m · {DIM}{} unprotected{RESET}",
                        fp_apps.len(),
                        direct_cnt,
                        unprot_cnt
                    );
                    println!("  {DIM}Run `aegisctl vault apps` to inspect or `aegisctl vault encrypt <app_id>` to encrypt any Flatpak.{RESET}");
                }
                ExitCode::SUCCESS
            }
            VaultCommands::Apps { json } => {
                let apps = engine.flatpak_vault_apps();
                if json {
                    println!("{}", serde_json::to_string_pretty(&apps).unwrap());
                    return ExitCode::SUCCESS;
                }
                if apps.is_empty() {
                    println!("{DIM}No installed Flatpak apps detected.{RESET}");
                    return ExitCode::SUCCESS;
                }
                use aegis_core::vault_manager::{FlatpakVaultMode, format_bytes};
                println!("{BOLD}Universal Flatpak Vaulting ({} installed apps):{RESET}\n", apps.len());
                for app in apps {
                    let status_badge = match &app.mode {
                        FlatpakVaultMode::DirectVault => {
                            if app.vault_open {
                                "\x1b[32mENCRYPTED · OPEN  \x1b[0m"
                            } else {
                                "\x1b[36mENCRYPTED · LOCKED\x1b[0m"
                            }
                        }
                        FlatpakVaultMode::Unprotected => "\x1b[90mUNPROTECTED       \x1b[0m",
                    };
                    let run_tag = if app.running { " \x1b[33m[RUNNING]\x1b[0m" } else { "" };
                    let rec_tag = if matches!(app.mode, FlatpakVaultMode::Unprotected)
                        && app.recommended_to_encrypt
                        && !app.suggestion_dismissed
                    {
                        " \x1b[33m[RECOMMENDED]\x1b[0m"
                    } else {
                        ""
                    };
                    let wrap_tag = if app.launcher_wrapped { " · launcher wrapped" } else { "" };
                    println!(
                        "  [{status_badge}] {BOLD}{:<24}{RESET} {DIM}{:<34}{RESET} {:>8}{rec_tag}{run_tag}",
                        app.name,
                        app.app_id,
                        format_bytes(app.data_size_bytes)
                    );
                    if let Some(ref vn) = app.vault_name {
                        println!(
                            "                       {DIM}Vault: {} · Mount: {}{}{RESET}",
                            vn, app.mount_point, wrap_tag
                        );
                    }
                }
                println!(
                    "\n{DIM}Encrypt any app: `aegisctl vault encrypt <app_id>` · Remove vault: `aegisctl vault decrypt <app_id>`{RESET}"
                );
                ExitCode::SUCCESS
            }
            VaultCommands::Suggestions { json } => {
                let suggestions = engine.pending_vault_suggestions();
                if json {
                    println!("{}", serde_json::to_string_pretty(&suggestions).unwrap());
                    return ExitCode::SUCCESS;
                }
                if suggestions.is_empty() {
                    println!("\x1b[32m[OK]\x1b[0m No pending sensitive Flatpak encryption suggestions.");
                    return ExitCode::SUCCESS;
                }
                use aegis_core::vault_manager::format_bytes;
                println!(
                    "{BOLD}Recommended Sensitive Flatpaks to Encrypt ({}):{RESET}\n",
                    suggestions.len()
                );
                for app in suggestions {
                    let run_tag = if app.running { " \x1b[33m[RUNNING]\x1b[0m" } else { "" };
                    println!(
                        "  \x1b[33m[RECOMMENDED]\x1b[0m {BOLD}{:<24}{RESET} {DIM}{:<34}{RESET} {:>8}{run_tag}",
                        app.name,
                        app.app_id,
                        format_bytes(app.data_size_bytes)
                    );
                }
                println!(
                    "\n{DIM}Encrypt: `aegisctl vault encrypt <app_id>` · Mute reminder: `aegisctl vault dismiss <app_id>`{RESET}"
                );
                ExitCode::SUCCESS
            }
            VaultCommands::Dismiss {
                app_id,
                reset,
                reset_all,
            } => {
                let res = if reset_all {
                    aegis_core::vault_manager::reset_flatpak_suggestion(None)
                } else if reset {
                    let Some(id) = app_id.as_deref() else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m Provide an <app_id> with `--reset` (or use `--reset-all`).");
                        return ExitCode::from(1);
                    };
                    aegis_core::vault_manager::reset_flatpak_suggestion(Some(id))
                } else {
                    let Some(id) = app_id.as_deref() else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m Provide a Flatpak <app_id> to dismiss (e.g. `aegisctl vault dismiss org.telegram.desktop`).");
                        return ExitCode::from(1);
                    };
                    aegis_core::vault_manager::dismiss_flatpak_suggestion(id)
                };
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
            VaultCommands::Encrypt {
                app_id,
                password_stdin,
            } => {
                let pw = if password_stdin {
                    let mut buf = String::new();
                    if std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf).is_err() {
                        eprintln!("\x1b[31m[ERR]\x1b[0m Failed reading password from stdin.");
                        return ExitCode::from(1);
                    }
                    Some(buf.lines().next().unwrap_or("").to_string())
                } else {
                    None
                };
                let res = aegis_core::vault_manager::encrypt_flatpak_app(&app_id, pw);
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
            VaultCommands::Decrypt {
                app_id,
                password_stdin,
            } => {
                let pw = if password_stdin {
                    let mut buf = String::new();
                    if std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf).is_err() {
                        eprintln!("\x1b[31m[ERR]\x1b[0m Failed reading password from stdin.");
                        return ExitCode::from(1);
                    }
                    Some(buf.lines().next().unwrap_or("").to_string())
                } else {
                    None
                };
                let res = aegis_core::vault_manager::decrypt_flatpak_app(&app_id, pw);
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
            VaultCommands::Create { name } => {
                let res = aegis_core::vault_manager::create_vault(&name, None);
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
            VaultCommands::Open {
                name,
                password_stdin,
            } => {
                let pw = if password_stdin {
                    let mut buf = String::new();
                    if std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf).is_err() {
                        eprintln!("\x1b[31m[ERR]\x1b[0m Failed reading password from stdin.");
                        return ExitCode::from(1);
                    }
                    Some(buf.lines().next().unwrap_or("").to_string())
                } else {
                    None
                };
                let res = aegis_core::vault_manager::open_vault_by_name_or_app_with_env(
                    &name,
                    pw,
                    &aegis_core::env::RealEnv,
                );
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
            VaultCommands::Close { name } => {
                let res = aegis_core::vault_manager::close_vault_by_name_or_app(&name);
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
        },
        Commands::Wallet { action } => match action {
            WalletCommands::Status { json } => {
                let st = engine.wallet_status();
                if json {
                    println!("{}", serde_json::to_string_pretty(&st).unwrap());
                    return ExitCode::SUCCESS;
                }
                let state = if st.initialized {
                    "\x1b[32mINITIALIZED\x1b[0m"
                } else {
                    "\x1b[33mNOT INITIALIZED\x1b[0m"
                };
                println!("{BOLD}Aegis Master Wallet (oo7):{RESET} [{state}]");
                println!("  {DIM}Backend:{RESET} {}", st.backend);
                println!("  {DIM}Keyring:{RESET} {}", st.keyring_path);
                println!(
                    "  {DIM}Managed vaults ({}):{RESET} {}",
                    st.managed_vaults.len(),
                    if st.managed_vaults.is_empty() {
                        "(none yet)".into()
                    } else {
                        st.managed_vaults.join(", ")
                    }
                );
                ExitCode::SUCCESS
            }
            WalletCommands::Init { password_stdin } => {
                let pw = if password_stdin {
                    let mut buf = String::new();
                    if std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf).is_err() {
                        eprintln!("\x1b[31m[ERR]\x1b[0m Failed reading password from stdin.");
                        return ExitCode::from(1);
                    }
                    Some(buf.lines().next().unwrap_or("").to_string())
                } else {
                    None
                };
                let res = aegis_core::wallet::init_wallet_interactive(pw);
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
            WalletCommands::ChangePassword => {
                let res = aegis_core::wallet::change_master_password_interactive(None, None);
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
            WalletCommands::List { password_stdin } => {
                let pw = if password_stdin {
                    let mut buf = String::new();
                    if std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf).is_err() {
                        eprintln!("\x1b[31m[ERR]\x1b[0m Failed reading password from stdin.");
                        return ExitCode::from(1);
                    }
                    buf.lines().next().unwrap_or("").to_string()
                } else {
                    match aegis_core::sys::run_cmd(
                        "kdialog",
                        &[
                            "--title",
                            "Unlock Aegis Master Wallet (oo7)",
                            "--password",
                            "Enter your Aegis Master Password to list stored vaults:",
                        ],
                    ) {
                        Ok(o) if o.success => o.stdout.trim_end_matches(&['\r', '\n'][..]).to_string(),
                        _ => {
                            eprintln!("\x1b[31m[ERR]\x1b[0m Cancelled or kdialog unavailable (use --password-stdin).");
                            return ExitCode::from(1);
                        }
                    }
                };
                match aegis_core::wallet::list_wallet_vault_ids_with_env(&pw, &aegis_core::env::RealEnv) {
                    Ok(ids) => {
                        println!("{BOLD}Vault keys stored in Aegis oo7 Master Wallet ({}):{RESET}", ids.len());
                        for id in ids {
                            println!("  • {id}");
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {e}");
                        ExitCode::from(1)
                    }
                }
            }
            WalletCommands::Enroll { vault_id } => {
                let res = aegis_core::wallet::enroll_vault_interactive(&vault_id, None, None);
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
        },
        Commands::Dns { action } => match action {
            DnsCommands::Status { json } => {
                let st = engine.dns_state();
                if json {
                    println!("{}", serde_json::to_string_pretty(&st).unwrap());
                    return ExitCode::SUCCESS;
                }
                let blk_badge = if st.blocky_service_active {
                    match st.blocky_blocking_enabled {
                        Some(true) => "\x1b[32mACTIVE · FILTERING\x1b[0m",
                        Some(false) => "\x1b[33mACTIVE · PAUSED\x1b[0m",
                        None => "\x1b[32mACTIVE\x1b[0m",
                    }
                } else {
                    "\x1b[90mSTOPPED\x1b[0m"
                };
                println!("{BOLD}Aegis DNS & Blocky Configuration:{RESET}");
                println!("  {DIM}Mode:{RESET}         {}", st.settings.mode.label());
                println!("  {DIM}Blocky:{RESET}       [{blk_badge}]");
                println!("  {DIM}Protocol:{RESET}     {}", st.settings.protocol.label());
                println!("  {DIM}Provider:{RESET}     {}", st.settings.provider.label());
                println!("  {DIM}Filtering:{RESET}    {}", st.settings.filter_level.label());
                println!(
                    "  {DIM}Log privacy:{RESET}  {}",
                    if st.settings.log_privacy { "hidden (privacy: true)" } else { "visible (privacy: false)" }
                );
                println!("  {DIM}Resolved DNS:{RESET} {}", st.active_resolved_dns);
                ExitCode::SUCCESS
            }
            DnsCommands::Blocky { action } => match action.to_lowercase().as_str() {
                "pause" => {
                    let res = engine.execute_action("blocky-pause-5m", false);
                    if res.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                        ExitCode::from(1)
                    }
                }
                "resume" => {
                    let res = engine.execute_action("blocky-resume", false);
                    if res.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                        ExitCode::from(1)
                    }
                }
                "on" | "enable" => {
                    let mut settings = engine.dns_state().settings;
                    settings.mode = aegis_core::dns_config::DnsMode::Blocky;
                    let res = aegis_core::dns_config::apply_dns_settings(&settings, &engine.config, false);
                    if res.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                        ExitCode::from(1)
                    }
                }
                "off" | "disable" => {
                    let mut settings = engine.dns_state().settings;
                    settings.mode = aegis_core::dns_config::DnsMode::DirectDot;
                    let res = aegis_core::dns_config::apply_dns_settings(&settings, &engine.config, false);
                    if res.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                        ExitCode::from(1)
                    }
                }
                other => {
                    eprintln!("\x1b[31m[ERR]\x1b[0m Unknown blocky action '{other}' (valid: on, off, pause, resume).");
                    ExitCode::from(1)
                }
            },
            DnsCommands::Set {
                mode,
                protocol,
                provider,
                filter,
                privacy_logs,
                dry_run,
            } => {
                use aegis_core::dns_config::{
                    DnsMode, DnsProtocol, DnsProvider, FilterLevel, apply_dns_settings,
                    render_blocky_config, render_resolved_dropin,
                };
                let mut settings = engine.dns_state().settings;
                if let Some(m) = mode {
                    let Some(parsed) = DnsMode::parse(&m) else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m Invalid --mode '{m}' (valid: blocky, direct-dot, dhcp).");
                        return ExitCode::from(1);
                    };
                    settings.mode = parsed;
                }
                if let Some(p) = protocol {
                    let Some(parsed) = DnsProtocol::parse(&p) else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m Invalid --protocol '{p}' (valid: doh-dot, doh, dot).");
                        return ExitCode::from(1);
                    };
                    settings.protocol = parsed;
                }
                if let Some(pr) = provider {
                    let Some(parsed) = DnsProvider::parse(&pr) else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m Invalid --provider '{pr}' (valid: quad9-dns4eu, quad9, dns4eu, cloudflare-security, cloudflare, digitale-gesellschaft, adguard).");
                        return ExitCode::from(1);
                    };
                    settings.provider = parsed;
                }
                if let Some(f) = filter {
                    let Some(parsed) = FilterLevel::parse(&f) else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m Invalid --filter '{f}' (valid: off, security, light, normal, pro, pro-plus, ultimate).");
                        return ExitCode::from(1);
                    };
                    settings.filter_level = parsed;
                }
                if let Some(priv_logs) = privacy_logs {
                    settings.log_privacy = priv_logs;
                }

                if dry_run {
                    println!("{BOLD}--- Preview /etc/blocky/config.yml ---{RESET}");
                    println!("{}", render_blocky_config(&settings, &engine.config));
                    println!("{BOLD}--- Preview /etc/systemd/resolved.conf.d/10-blocky.conf ---{RESET}");
                    match render_resolved_dropin(&settings, &engine.config) {
                        Some(txt) => println!("{txt}"),
                        None => println!("{DIM}(removed — system DHCP DNS restored){RESET}"),
                    }
                    return ExitCode::SUCCESS;
                }

                let res = apply_dns_settings(&settings, &engine.config, false);
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
        },
        Commands::Services {
            scope,
            only,
            search,
            json,
        } => {
            use aegis_core::services::ServiceScope;
            let report = engine.list_services();
            let q = search.as_deref().map(|s| s.to_lowercase());
            let filtered: Vec<_> = report
                .services
                .into_iter()
                .filter(|s| match scope.to_lowercase().as_str() {
                    "system" => s.scope == ServiceScope::System,
                    "user" => s.scope == ServiceScope::User,
                    _ => true,
                })
                .filter(|s| match only.to_lowercase().as_str() {
                    "active" | "running" => s.active_state == "active",
                    "boot" | "enabled" => s.starts_on_boot,
                    "failed" => s.active_state == "failed",
                    "disabled" | "masked" => {
                        s.unit_file_state == "disabled" || s.unit_file_state == "masked"
                    }
                    "security" => s.is_security_service,
                    _ => true,
                })
                .filter(|s| {
                    if let Some(ref needle) = q {
                        s.unit.to_lowercase().contains(needle)
                            || s.description.to_lowercase().contains(needle)
                    } else {
                        true
                    }
                })
                .collect();

            if json {
                println!("{}", serde_json::to_string_pretty(&filtered).unwrap());
                return ExitCode::SUCCESS;
            }

            println!(
                "{BOLD}System & User Services:{RESET} {} shown ({} active · {} boot-enabled · {} failed · {} system / {} user)\n",
                filtered.len(),
                report.summary.active_count,
                report.summary.boot_enabled_count,
                report.summary.failed_count,
                report.summary.system_count,
                report.summary.user_count
            );
            for s in filtered {
                let st_col = if s.active_state == "failed" {
                    "\x1b[31m"
                } else if s.active_state == "active" {
                    "\x1b[32m"
                } else {
                    "\x1b[90m"
                };
                let boot_col = if s.starts_on_boot {
                    "\x1b[36m"
                } else if s.unit_file_state == "masked" {
                    "\x1b[31m"
                } else {
                    "\x1b[90m"
                };
                let state_txt = format!("{}/{}", s.active_state, s.sub_state);
                let boot_txt = if s.starts_on_boot {
                    format!("boot:{}", s.unit_file_state)
                } else {
                    s.unit_file_state.clone()
                };
                println!(
                    "  {st_col}[{:<15}]{RESET} {boot_col}[{:<15}]{RESET} {DIM}{:<6}{RESET} {BOLD}{:<38}{RESET} {DIM}{}{RESET}",
                    state_txt,
                    boot_txt,
                    s.scope.label(),
                    s.unit,
                    s.description
                );
            }
            ExitCode::SUCCESS
        }
        Commands::Service { action, unit, user } => {
            use aegis_core::services::{ServiceAction, ServiceScope, control_service};
            let act = match action.to_lowercase().as_str() {
                "start" => ServiceAction::Start,
                "stop" => ServiceAction::Stop,
                "restart" => ServiceAction::Restart,
                "enable" => ServiceAction::Enable,
                "disable" => ServiceAction::Disable,
                "enable-now" => ServiceAction::EnableNow,
                "disable-now" => ServiceAction::DisableNow,
                other => {
                    eprintln!(
                        "\x1b[31m[ERR]\x1b[0m Unknown action '{other}' (valid: start, stop, restart, enable, disable, enable-now, disable-now)."
                    );
                    return ExitCode::from(1);
                }
            };
            let scope = if user {
                ServiceScope::User
            } else {
                ServiceScope::System
            };
            let res = control_service(&unit, scope, act, false);
            if res.success {
                println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                ExitCode::from(1)
            }
        }
        Commands::Vpn { action } => {
            use aegis_core::vpn_config::{
                self, VpnMode, add_cidr_vpn_bypass, apply_vpn_mode, remove_cidr_vpn_bypass,
                set_desktop_vpn_bypass, set_flatpak_vpn_bypass, set_vpn_active,
            };
            match action {
                VpnCommands::Status { json } => {
                    let st = engine.vpn_state();
                    if json {
                        println!("{}", serde_json::to_string_pretty(&st).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    let conn_badge = if st.active && st.interface_up {
                        "\x1b[32m[CONNECTED]\x1b[0m"
                    } else if st.active {
                        "\x1b[33m[STARTING]\x1b[0m"
                    } else {
                        "\x1b[33m[DISCONNECTED]\x1b[0m"
                    };
                    let boot_str = if st.enabled_at_boot {
                        "\x1b[32menabled (Global at boot)\x1b[0m"
                    } else {
                        "\x1b[90mdisabled (Manual)\x1b[0m"
                    };
                    println!("{BOLD}Aegis Global VPN & Split-Tunnel Status:{RESET}");
                    println!("  Tunnel:        {conn_badge} ({} · iface `{}`)", st.service_unit, st.interface);
                    println!("  Policy:        {BOLD}{}{RESET}", st.mode.label());
                    println!("  Auto-start:    {boot_str}");
                    println!(
                        "  Bypass slice:  {} ({}) · {} running unit(s)",
                        st.bypass_slice,
                        if st.bypass_slice_active { "active" } else { "inactive" },
                        st.running_bypass_units.len()
                    );
                    println!(
                        "  Exceptions:    {} Flatpak app(s) · {} native launcher(s) · {} IP/CIDR rule(s)",
                        st.bypassed_flatpak_count(),
                        st.bypassed_desktop_count(),
                        st.cidr_exceptions.len()
                    );
                    ExitCode::SUCCESS
                }
                VpnCommands::On => {
                    let out = set_vpn_active(true, &engine.config, false);
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                VpnCommands::Off => {
                    let out = set_vpn_active(false, &engine.config, false);
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                VpnCommands::Mode { policy } => {
                    let Some(mode) = VpnMode::parse(&policy) else {
                        eprintln!(
                            "\x1b[31m[ERR]\x1b[0m Unknown VPN mode '{policy}' (valid: global, on-demand, disabled)."
                        );
                        return ExitCode::from(1);
                    };
                    let out = apply_vpn_mode(mode, &engine.config, false);
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                VpnCommands::Exceptions { json } => {
                    let st = vpn_config::inspect_vpn_state(&engine.config);
                    if json {
                        println!("{}", serde_json::to_string_pretty(&st).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    println!("{BOLD}VPN Split-Tunnel Exceptions:{RESET}\n");
                    println!("{BOLD}  Flatpak Apps ({} bypassed / {} installed):{RESET}", st.bypassed_flatpak_count(), st.flatpak_apps.len());
                    for app in &st.flatpak_apps {
                        let badge = if app.bypassed {
                            if app.running_in_bypass {
                                "\x1b[33m[BYPASS · LIVE]\x1b[0m"
                            } else {
                                "\x1b[33m[BYPASS]       \x1b[0m"
                            }
                        } else {
                            "\x1b[32m[VIA VPN]      \x1b[0m"
                        };
                        println!("    {badge} {BOLD}{:<24}{RESET} {DIM}{}{RESET}", app.name, app.app_id);
                    }
                    println!("\n{BOLD}  Native Desktop Launchers ({} bypassed / {} found):{RESET}", st.bypassed_desktop_count(), st.desktop_apps.len());
                    if st.desktop_apps.is_empty() {
                        println!("    {DIM}(none in ~/.local/share/applications){RESET}");
                    } else {
                        for d in &st.desktop_apps {
                            let badge = if d.bypassed {
                                "\x1b[33m[BYPASS]\x1b[0m"
                            } else {
                                "\x1b[32m[VIA VPN]\x1b[0m"
                            };
                            println!("    {badge} {BOLD}{:<24}{RESET} {DIM}{}{RESET}", d.name, d.desktop_file);
                        }
                    }
                    println!("\n{BOLD}  Destination IPv4 / CIDR Rules ({}):{RESET}", st.cidr_exceptions.len());
                    if st.cidr_exceptions.is_empty() {
                        println!("    {DIM}(none — add with `aegisctl vpn bypass-ip <ip-or-cidr> --label <name>`){RESET}");
                    } else {
                        for c in &st.cidr_exceptions {
                            println!("    \x1b[33m[DIRECT]\x1b[0m {BOLD}{:<20}{RESET} {DIM}{}{RESET}", c.cidr, c.label);
                        }
                    }
                    if !st.running_bypass_units.is_empty() {
                        println!("\n{BOLD}  Currently Active in {}:{RESET}", st.bypass_slice);
                        for u in &st.running_bypass_units {
                            println!("    • {u}");
                        }
                    }
                    ExitCode::SUCCESS
                }
                VpnCommands::BypassApp { app_id, remove } => {
                    let out = set_flatpak_vpn_bypass(&app_id, !remove, &engine.config);
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                VpnCommands::BypassDesktop {
                    desktop_file,
                    remove,
                } => {
                    let out = set_desktop_vpn_bypass(&desktop_file, !remove, &engine.config);
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                VpnCommands::BypassIp {
                    cidr,
                    label,
                    remove,
                } => {
                    let out = if remove {
                        remove_cidr_vpn_bypass(&cidr, &engine.config, false)
                    } else {
                        add_cidr_vpn_bypass(&cidr, &label, &engine.config, false)
                    };
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
            }
        }
        Commands::Opensnitch { action } => {
            use aegis_core::opensnitch_config::{
                self, OPENSNITCH_CONFIG_PATH, OpenSnitchAction, OpenSnitchDuration,
                OpenSnitchFirewallBackend, OpenSnitchLogLevel, ProcMonitorMethod, RuleKind,
                apply_opensnitch_settings, control_opensnitch_service, delete_opensnitch_rule,
                merge_opensnitch_config,
            };
            match action {
                OpenSnitchCommands::Status { json } => {
                    let st = engine.opensnitch_state();
                    if json {
                        println!("{}", serde_json::to_string_pretty(&st).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    let daemon_badge = if st.daemon_active {
                        "\x1b[32m[ACTIVE]\x1b[0m"
                    } else {
                        "\x1b[31m[STOPPED]\x1b[0m"
                    };
                    let ui_badge = if st.ui_running {
                        "\x1b[32mrunning\x1b[0m"
                    } else {
                        "\x1b[33mnot running\x1b[0m"
                    };
                    let boot_badge = if st.enabled_at_boot {
                        "\x1b[32menabled\x1b[0m"
                    } else {
                        "\x1b[90mdisabled\x1b[0m"
                    };
                    let warp_badge = if st.warp_exclusion_ok {
                        "\x1b[32mOK (tunnel excluded)\x1b[0m"
                    } else {
                        "\x1b[33mmissing exclusion\x1b[0m"
                    };
                    println!("{BOLD}Aegis OpenSnitch Outbound App Firewall:{RESET}");
                    println!("  Daemon:            {daemon_badge} ({})", st.service_unit);
                    println!("  Auto-start:        {boot_badge}");
                    println!("  Desktop UI:        {ui_badge}");
                    println!("  Default action:    {BOLD}{}{RESET}", st.settings.default_action.label());
                    println!("  Default duration:  {}", st.settings.default_duration.label());
                    println!(
                        "  Monitor / Backend: {} · {}",
                        st.settings.proc_monitor_method.label(),
                        st.settings.firewall_backend.label()
                    );
                    println!(
                        "  Flags:             intercept_unknown={} · queue_bypass={} · checksums={} · flush_on_start={}",
                        st.settings.intercept_unknown,
                        st.settings.queue_bypass,
                        st.settings.enable_checksums,
                        st.settings.flush_conns_on_start
                    );
                    println!("  Log level:         {}", st.settings.log_level.label());
                    println!("  WARP safety rule:  {warp_badge}");
                    println!(
                        "  Saved rules:       {} total ({} allow/system · {} deny)",
                        st.rules.len(),
                        st.allow_rule_count(),
                        st.deny_rule_count()
                    );
                    ExitCode::SUCCESS
                }
                OpenSnitchCommands::On => {
                    let out = control_opensnitch_service("start", false);
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                OpenSnitchCommands::Off => {
                    let out = control_opensnitch_service("stop", false);
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                OpenSnitchCommands::Restart => {
                    let out = control_opensnitch_service("restart", false);
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                OpenSnitchCommands::BootOn => {
                    let out = control_opensnitch_service("enable", false);
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                OpenSnitchCommands::BootOff { stop } => {
                    let verb = if stop { "disable-now" } else { "disable" };
                    let out = control_opensnitch_service(verb, false);
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                OpenSnitchCommands::Set {
                    default_action,
                    duration,
                    monitor,
                    backend,
                    intercept_unknown,
                    queue_bypass,
                    checksums,
                    flush_on_start,
                    log_level,
                    dry_run,
                } => {
                    let mut settings = engine.opensnitch_state().settings;
                    if let Some(ref a) = default_action {
                        match OpenSnitchAction::parse(a) {
                            Some(v) => settings.default_action = v,
                            None => {
                                eprintln!("\x1b[31m[ERR]\x1b[0m Unknown --default-action '{a}' (valid: deny, allow, reject).");
                                return ExitCode::from(1);
                            }
                        }
                    }
                    if let Some(ref d) = duration {
                        match OpenSnitchDuration::parse(d) {
                            Some(v) => settings.default_duration = v,
                            None => {
                                eprintln!("\x1b[31m[ERR]\x1b[0m Unknown --duration '{d}' (valid: once, until-restart, always).");
                                return ExitCode::from(1);
                            }
                        }
                    }
                    if let Some(ref m) = monitor {
                        match ProcMonitorMethod::parse(m) {
                            Some(v) => settings.proc_monitor_method = v,
                            None => {
                                eprintln!("\x1b[31m[ERR]\x1b[0m Unknown --monitor '{m}' (valid: ebpf, proc, audit).");
                                return ExitCode::from(1);
                            }
                        }
                    }
                    if let Some(ref b) = backend {
                        match OpenSnitchFirewallBackend::parse(b) {
                            Some(v) => settings.firewall_backend = v,
                            None => {
                                eprintln!("\x1b[31m[ERR]\x1b[0m Unknown --backend '{b}' (valid: nftables, iptables).");
                                return ExitCode::from(1);
                            }
                        }
                    }
                    if let Some(v) = intercept_unknown {
                        settings.intercept_unknown = v;
                    }
                    if let Some(v) = queue_bypass {
                        settings.queue_bypass = v;
                    }
                    if let Some(v) = checksums {
                        settings.enable_checksums = v;
                    }
                    if let Some(v) = flush_on_start {
                        settings.flush_conns_on_start = v;
                    }
                    if let Some(ref l) = log_level {
                        match OpenSnitchLogLevel::parse(l) {
                            Some(v) => settings.log_level = v,
                            None => {
                                eprintln!("\x1b[31m[ERR]\x1b[0m Unknown --log-level '{l}' (valid: debug, info, important, warning, error).");
                                return ExitCode::from(1);
                            }
                        }
                    }

                    if dry_run {
                        let existing = std::fs::read_to_string(OPENSNITCH_CONFIG_PATH).ok();
                        match merge_opensnitch_config(existing.as_deref(), &settings) {
                            Ok(preview) => {
                                println!("{BOLD}--- Preview {OPENSNITCH_CONFIG_PATH} ---{RESET}");
                                print!("{preview}");
                                return ExitCode::SUCCESS;
                            }
                            Err(msg) => {
                                eprintln!("\x1b[31m[ERR]\x1b[0m {msg}");
                                return ExitCode::from(1);
                            }
                        }
                    }

                    let out = apply_opensnitch_settings(&settings, false);
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                OpenSnitchCommands::Rules { json } => {
                    let st = opensnitch_config::inspect_opensnitch_state(&engine.config);
                    if json {
                        println!("{}", serde_json::to_string_pretty(&st.rules).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    println!(
                        "{BOLD}OpenSnitch Saved Rules ({} total):{RESET}\n",
                        st.rules.len()
                    );
                    for r in &st.rules {
                        let badge = match r.kind {
                            RuleKind::System => "\x1b[36m[SYSTEM]\x1b[0m",
                            RuleKind::Allow => "\x1b[32m[ALLOW] \x1b[0m",
                            RuleKind::Deny => "\x1b[31m[DENY]  \x1b[0m",
                        };
                        println!("  {badge} {BOLD}{:<42}{RESET} {DIM}{}{RESET}", r.display_name, r.filename);
                    }
                    ExitCode::SUCCESS
                }
                OpenSnitchCommands::DeleteRule { filename } => {
                    let out = delete_opensnitch_rule(&filename, false);
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
            }
        }
        Commands::Edr { action } => {
            use aegis_core::edr::{
                add_ignored_process, collect_edr_alerts, install_auditd_rules,
                remove_ignored_process, render_auditd_rules, render_tetragon_policy,
                render_tetragon_quadlet, run_edr_purple_self_test, stage_tetragon_policy,
                uninstall_auditd_rules,
            };
            use aegis_core::env::{RealEnv, SystemEnv};
            match action {
                EdrCommands::Status { json } => {
                    let st = engine.edr_status();
                    if json {
                        println!("{}", serde_json::to_string_pretty(&st).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    println!("{BOLD}Aegis Layered EDR Posture:{RESET}");
                    println!("  Layer 0 (Live heuristics): \x1b[32m[ACTIVE]\x1b[0m (cross-vault FD, oo7 wallet, fileless/memfd)");
                    println!(
                        "  Layer 1 (Linux auditd):    {} (rules installed: {})",
                        if st.auditd_active { "\x1b[32m[ACTIVE]\x1b[0m" } else { "\x1b[33m[INACTIVE]\x1b[0m" },
                        st.auditd_rules_installed
                    );
                    println!(
                        "  Layer 2 (Tetragon eBPF):   {} (policy: {}, sigkill: {})",
                        if st.tetragon_active { "\x1b[32m[ACTIVE]\x1b[0m" } else { "\x1b[90m[NOT DEPLOYED]\x1b[0m" },
                        st.tetragon_policy_installed,
                        st.tetragon_enforce_sigkill
                    );
                    println!(
                        "  Kernel LSMs:               SELinux={} · yama/ptrace_scope={} · bpf_lsm={} · landlock={}",
                        if st.selinux_enforcing { "Enforcing" } else { "Permissive/Off" },
                        st.yama_ptrace_scope.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
                        st.bpf_lsm_available,
                        st.landlock_available
                    );
                    println!("  Active alerts right now:   {}", st.recent_alerts.len());
                    for a in &st.recent_alerts {
                        println!("    \x1b[31m[{}]\x1b[0m {} ({})", a.rule_id, a.summary, a.detail);
                    }
                    ExitCode::SUCCESS
                }
                EdrCommands::Alerts { json } => {
                    let alerts = collect_edr_alerts(30);
                    if json {
                        println!("{}", serde_json::to_string_pretty(&alerts).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    if alerts.is_empty() {
                        println!("\x1b[32m[OK]\x1b[0m No suspicious EDR activity detected right now.");
                        return ExitCode::SUCCESS;
                    }
                    println!("{BOLD}Aegis EDR Alerts ({}):{RESET}", alerts.len());
                    for a in &alerts {
                        println!(
                            "  \x1b[31m[{}]\x1b[0m {} — {}",
                            a.rule_id, a.summary, a.recommended_action
                        );
                        println!("    {DIM}{}{RESET}", a.detail);
                    }
                    ExitCode::from(2)
                }
                EdrCommands::RenderAuditd => {
                    print!("{}", render_auditd_rules(&RealEnv.home_dir(), RealEnv.uid()));
                    ExitCode::SUCCESS
                }
                EdrCommands::RenderTetragon { enforce } => {
                    print!("{}", render_tetragon_policy(&RealEnv.home_dir(), enforce));
                    ExitCode::SUCCESS
                }
                EdrCommands::RenderQuadlet => {
                    print!("{}", render_tetragon_quadlet());
                    ExitCode::SUCCESS
                }
                EdrCommands::InstallAuditd => {
                    let out = install_auditd_rules(false);
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                EdrCommands::UninstallAuditd => {
                    let out = uninstall_auditd_rules(false);
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                EdrCommands::StageTetragon { enforce } => {
                    let out = stage_tetragon_policy(enforce, false);
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                EdrCommands::Ignore { process, remove } => {
                    let out = if remove {
                        remove_ignored_process(&process)
                    } else {
                        add_ignored_process(&process)
                    };
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                EdrCommands::SelfTest => {
                    let out = run_edr_purple_self_test();
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
            }
        }
        Commands::DesktopMenus { action } => {
            use aegis_core::desktop_menus;
            match action {
                DesktopMenusCommands::Status { json } => {
                    let st = desktop_menus::dolphin_menus_status();
                    if json {
                        println!("{}", serde_json::to_string_pretty(&st).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    println!("{BOLD}Menús contextuales de KDE Dolphin ({}){RESET}", st.directory);
                    for e in &st.entries {
                        let tag = if e.installed {
                            "\x1b[32m[INSTALADO]\x1b[0m"
                        } else {
                            "\x1b[33m[FALTA]\x1b[0m"
                        };
                        println!("  {tag} {}", e.filename);
                    }
                    if st.all_installed {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                DesktopMenusCommands::Install => match desktop_menus::install_dolphin_menus() {
                    Ok(st) => {
                        println!(
                            "\x1b[32m[OK]\x1b[0m {} menús contextuales instalados en {}",
                            st.entries.len(),
                            st.directory
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {e}");
                        ExitCode::from(1)
                    }
                },
                DesktopMenusCommands::Uninstall => match desktop_menus::uninstall_dolphin_menus() {
                    Ok(n) => {
                        println!("\x1b[32m[OK]\x1b[0m Eliminados {n} menú(s) contextuales de Dolphin.");
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {e}");
                        ExitCode::from(1)
                    }
                },
            }
        }
        Commands::Harden { action } => {
            use aegis_core::hardening;
            match action {
                HardenCommands::Status { json } => {
                    let st = hardening::inspect_hardening();
                    if json {
                        println!("{}", serde_json::to_string_pretty(&st).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    println!(
                        "{BOLD}Aegis Kernel Hardening ({}/{} sysctls conformes){RESET}",
                        st.sysctl_compliant_count, st.sysctl_total_count
                    );
                    println!(
                        "  Archivo gestionado : {} ({})",
                        st.sysctl_config_path,
                        if st.sysctl_config_present { "presente" } else { "no instalado" }
                    );
                    for item in &st.sysctls {
                        let tag = if item.compliant {
                            "\x1b[32m[OK]\x1b[0m"
                        } else {
                            "\x1b[33m[WARN]\x1b[0m"
                        };
                        println!(
                            "  {tag} {:<36} actual={:<6} objetivo={}  {DIM}{}{RESET}",
                            item.key,
                            item.current.as_deref().unwrap_or("n/a"),
                            item.recommended,
                            item.description
                        );
                    }
                    println!();
                    let v6_tag = if st.ipv6.leaking {
                        "\x1b[31m[LEAK]\x1b[0m"
                    } else {
                        "\x1b[32m[OK]\x1b[0m"
                    };
                    println!("{BOLD}Comprobación anti-fugas IPv6:{RESET} {v6_tag} {}", st.ipv6.summary);
                    let mac_tag = if st.mac_randomization.enabled {
                        "\x1b[32m[ACTIVO]\x1b[0m"
                    } else {
                        "\x1b[33m[INACTIVO]\x1b[0m"
                    };
                    println!(
                        "{BOLD}MAC Randomization (NetworkManager):{RESET} {mac_tag} {}",
                        st.mac_randomization.config_path
                    );
                    if st.ipv6.leaking {
                        ExitCode::from(2)
                    } else if st.sysctl_compliant_count < st.sysctl_total_count {
                        ExitCode::from(1)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                HardenCommands::RenderSysctl => {
                    print!("{}", hardening::render_hardening_sysctl_conf());
                    ExitCode::SUCCESS
                }
                HardenCommands::Apply { pkexec } => {
                    match hardening::apply_sysctl_hardening(pkexec) {
                        Ok(out) if out.success => {
                            println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                            ExitCode::SUCCESS
                        }
                        Ok(out) => {
                            eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                            ExitCode::from(1)
                        }
                        Err(e) => {
                            eprintln!("\x1b[31m[ERR]\x1b[0m {e}");
                            ExitCode::from(1)
                        }
                    }
                }
                HardenCommands::Ipv6Check { json } => {
                    let v6 = hardening::inspect_ipv6_leak();
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v6).unwrap());
                    } else {
                        let tag = if v6.leaking { "\x1b[31m[LEAK]\x1b[0m" } else { "\x1b[32m[OK]\x1b[0m" };
                        println!("{tag} {}", v6.summary);
                        for r in &v6.non_vpn_v6_routes {
                            println!("  \x1b[33m-> {}\x1b[0m", r);
                        }
                    }
                    if v6.leaking { ExitCode::from(2) } else { ExitCode::SUCCESS }
                }
                HardenCommands::MacRandomization { state, pkexec } => {
                    let enabled = match state.to_lowercase().as_str() {
                        "on" | "enable" | "true" | "1" => true,
                        "off" | "disable" | "false" | "0" => false,
                        _ => {
                            eprintln!("Estado inválido `{state}` (usa `on` o `off`).");
                            return ExitCode::from(1);
                        }
                    };
                    match hardening::set_mac_randomization(enabled, pkexec) {
                        Ok(out) if out.success => {
                            println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                            ExitCode::SUCCESS
                        }
                        Ok(out) => {
                            eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                            ExitCode::from(1)
                        }
                        Err(e) => {
                            eprintln!("\x1b[31m[ERR]\x1b[0m {e}");
                            ExitCode::from(1)
                        }
                    }
                }
            }
        }
        Commands::Privacy { action } => {
            use aegis_core::privacy;
            match action {
                PrivacyCommands::Status { json } => {
                    let st = privacy::inspect_privacy_status();
                    if json {
                        println!("{}", serde_json::to_string_pretty(&st).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    println!("{BOLD}Aegis Privacidad e Higiene ({}){RESET}", st.config_path);
                    println!(
                        "  Auto-limpieza portapapeles : {}",
                        if st.config.clipboard_autoclear_secs > 0 {
                            format!("ACTIVA cada {} s (Klipper: {})", st.config.clipboard_autoclear_secs, if st.klipper_available { "disponible" } else { "no detectado" })
                        } else {
                            "Desactivada (usa `aegisctl privacy clipboard 30`)".into()
                        }
                    );
                    println!(
                        "  Bluetooth bajo demanda     : {}",
                        if !st.bluetooth.available {
                            "Sin adaptador detectado".into()
                        } else if st.bluetooth.powered {
                            format!(
                                "ENCENDIDO (conectados: {})",
                                if st.bluetooth.connected_devices.is_empty() {
                                    "ninguno".into()
                                } else {
                                    st.bluetooth.connected_devices.join(", ")
                                }
                            )
                        } else {
                            "APAGADO".into()
                        }
                    );
                    println!(
                        "  Auto-apagado Bluetooth     : {}",
                        if st.config.bluetooth_auto_off_mins > 0 {
                            format!("ACTIVO tras {} min sin dispositivos", st.config.bluetooth_auto_off_mins)
                        } else {
                            "Desactivado (usa `aegisctl privacy bluetooth-auto-off 10`)".into()
                        }
                    );
                    ExitCode::SUCCESS
                }
                PrivacyCommands::Clipboard { seconds } => {
                    let mut cfg = privacy::load_privacy_config();
                    cfg.clipboard_autoclear_secs = seconds;
                    match privacy::save_privacy_config(&cfg) {
                        Ok(()) => {
                            if seconds > 0 {
                                println!("\x1b[32m[OK]\x1b[0m Auto-limpieza de portapapeles configurada en {seconds} s (gestionada por aegis-watchd).");
                            } else {
                                println!("\x1b[32m[OK]\x1b[0m Auto-limpieza de portapapeles desactivada.");
                            }
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("\x1b[31m[ERR]\x1b[0m {e}");
                            ExitCode::from(1)
                        }
                    }
                }
                PrivacyCommands::ClearClipboard => {
                    let out = privacy::clear_clipboard_now();
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                PrivacyCommands::Bluetooth { state } => {
                    let on = match state.to_lowercase().as_str() {
                        "on" | "enable" | "true" | "1" => true,
                        "off" | "disable" | "false" | "0" => false,
                        _ => {
                            eprintln!("Estado inválido `{state}` (usa `on` o `off`).");
                            return ExitCode::from(1);
                        }
                    };
                    let out = privacy::set_bluetooth_power(on);
                    if out.success {
                        println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                        ExitCode::from(1)
                    }
                }
                PrivacyCommands::BluetoothAutoOff { minutes } => {
                    let mut cfg = privacy::load_privacy_config();
                    cfg.bluetooth_auto_off_mins = minutes;
                    match privacy::save_privacy_config(&cfg) {
                        Ok(()) => {
                            if minutes > 0 {
                                println!("\x1b[32m[OK]\x1b[0m Auto-apagado de Bluetooth configurado tras {minutes} min sin dispositivos.");
                            } else {
                                println!("\x1b[32m[OK]\x1b[0m Auto-apagado de Bluetooth desactivado.");
                            }
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("\x1b[31m[ERR]\x1b[0m {e}");
                            ExitCode::from(1)
                        }
                    }
                }
            }
        }
        Commands::OpenIsolated { file } => {
            use aegis_core::landlock_sandbox::{SandboxPolicy, SandboxProfile, exec_sandboxed};
            use aegis_core::sys::command_exists;

            let canonical = file.canonicalize().unwrap_or(file);
            let ext = canonical
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_lowercase();

            let candidates: &[&str] = match ext.as_str() {
                "pdf" | "epub" | "djvu" | "ps" => &["okular", "evince", "zathura"],
                "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "svg" => {
                    &["gwenview", "loupe", "imv", "eog"]
                }
                "mp4" | "mkv" | "webm" | "avi" | "mov" => &["mpv", "haruna", "vlc", "dragon"],
                _ => &["kwrite", "kate", "less"],
            };

            let Some(viewer) = candidates.iter().copied().find(|c| command_exists(c)) else {
                eprintln!(
                    "No se encontró ningún visor local instalado para `.{ext}` (buscados: {}).",
                    candidates.join(", ")
                );
                return ExitCode::from(1);
            };

            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/tmp"));
            let home = std::env::var("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("/root"));
            let mut policy = SandboxPolicy::for_profile(SandboxProfile::Media, &cwd, &home);
            policy.add_ro(canonical.clone());

            let args = vec![canonical.to_string_lossy().to_string()];
            if let Err(e) = exec_sandboxed(viewer, &args, &policy) {
                eprintln!("[aegis open-isolated] Error lanzando {viewer}: {e}");
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        Commands::Install {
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
        } => {
            use aegis_core::installer::{
                InstallEvent, InstallOptions, InstallProfile, install_aegis_with_progress,
            };
            use std::io::Write;

            let Some(prof) = InstallProfile::parse(&profile) else {
                eprintln!("Perfil desconocido `{profile}` (usa `user`, `recommended` o `full`).");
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
                    "{BOLD}Instalador Aegis{} — perfil {}{RESET}",
                    if dry_run { " [DRY-RUN]" } else { "" },
                    prof.label()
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
                    eprintln!("\x1b[31m[ERR]\x1b[0m Error durante la instalación: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Commands::Uninstall {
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
        } => {
            use aegis_core::installer::{
                InstallEvent, UninstallOptions, uninstall_aegis_with_progress,
            };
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
                    "{BOLD}Desinstalador Aegis{}{RESET}",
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
                    eprintln!("\x1b[31m[ERR]\x1b[0m Error durante la desinstalación: {e}");
                    ExitCode::from(1)
                }
            }
        }
    }
}
