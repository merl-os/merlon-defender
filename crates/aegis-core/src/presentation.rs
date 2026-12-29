//! Shared check presentation and UI page routing.
//!
//! Single source of truth consumed by both `aegis-ui` and `aegis-watchd` so
//! notifications and desktop screens always show identical, plain
//! explanations and route every check to the right section.

use crate::model::{CheckResult, Severity};
use crate::{l10n::tr, trf};

/// Maps a shield ID to its default UI section route.
pub fn shield_target_page(shield_id: &str) -> &'static str {
    match shield_id {
        "network-dns" => "dns",
        "firewalls" => "opensnitch",
        "hardware-firmware" | "system-updates" | "isolation" => "system",
        "vaults" => "vaults",
        _ => "overview",
    }
}

/// Maps any shield check ID accurately to the section that owns it.
pub fn check_target_page(shield_id: &str, check_id: &str) -> &'static str {
    match check_id {
        "blocky-status" | "blocky-api" | "dns-leaks" => "dns",
        "warp-tunnel" => "vpn",
        "chrony-nts" => "system",
        id if id.starts_with("opensnitch") || id.contains("firewall") => "opensnitch",
        id if id.starts_with("vault") || id.contains("wallet") => "vaults",
        id if id.contains("secure-boot")
            || id.starts_with("bios")
            || id.starts_with("hsi")
            || id.contains("firmware")
            || id.contains("update")
            || id.contains("selinux")
            || id.contains("apparmor") =>
        {
            "system"
        }
        _ => shield_target_page(shield_id),
    }
}

/// Short human-readable area name for notifications and summaries.
pub fn area_label(page: &str) -> &'static str {
    match page {
        "dns" => "DNS",
        "vpn" => "VPN",
        "opensnitch" => tr("Firewall"),
        "vaults" => tr("Vaults"),
        "edr" => "EDR",
        "system" => tr("System"),
        _ => tr("Security"),
    }
}

/// Plain title for a security check.
pub fn check_title<'a>(check_id: &str, fallback: &'a str) -> &'a str {
    match check_id {
        "blocky-status" => tr("Encrypted DNS resolution and filtering"),
        "blocky-api" => tr("Who can pause the DNS filter"),
        "dns-leaks" => tr("Protection against DNS leaks"),
        "warp-tunnel" => tr("VPN tunnel (Cloudflare WARP)"),
        "chrony-nts" => tr("Authenticated clock (Chrony NTS)"),
        "opensnitch-daemon" => tr("OpenSnitch outgoing firewall"),
        "opensnitch-policy" => tr("New connections without an answer"),
        "opensnitch-warp-excl" => tr("The VPN can be blocked"),
        "inbound-firewall" | "firewalld-zone" => tr("Incoming firewall of the system"),
        "secure-boot" => tr("Secure Boot"),
        "kernel-lockdown" => tr("Locked kernel (lockdown)"),
        "nvidia-signing" => tr("Signed NVIDIA driver"),
        "nvidia-flatpak-gl" => tr("NVIDIA driver of the Flatpak applications"),
        "selinux" => tr("Mandatory access control (SELinux or AppArmor)"),
        "sysctl-hardening" => tr("Kernel protections"),
        "kernel-kargs" => tr("Memory protections at startup"),
        "webrtc-guards" => tr("Your address hidden in the browsers"),
        "game-sandbox" => tr("Isolation of games and other programs"),
        "coredumps-disabled" => tr("Memory of the programs that crash"),
        "vault-inventory" => tr("Encrypted vaults"),
        "flatpak-browsers" => tr("Isolation of the Flatpak browsers"),
        "flatpak-apps" => tr("Isolation of the Flatpak applications"),
        "fwupd-hsi" => tr("Hardware security (fwupd HSI)"),
        _ => fallback,
    }
}

/// Plain explanation of a check's current status.
pub fn check_detail(check: &CheckResult) -> String {
    let d = check.detail.as_str();
    match check.id.as_str() {
        "blocky-status" if d.contains("PAUSED") => {
            tr("The Blocky proxy is active, but domain filtering is paused.").into()
        }
        "blocky-status" if d.contains("local filtering disabled") => {
            tr("Blocky proxy active with encrypted DNS (local filtering turned off on purpose).")
                .into()
        }
        "blocky-status" if d.contains("Direct DoT mode active") => {
            tr("Direct DoT mode active with systemd-resolved (encrypted DNS without Blocky).").into()
        }
        "blocky-status" if d.contains("System DHCP DNS mode active") => {
            tr("The computer uses the automatic, unencrypted DNS of the router/ISP (Blocky off).").into()
        }
        "blocky-status" if d.contains("systemd-resolved.service is not active") => {
            tr("systemd-resolved is stopped while direct DoT mode is set.").into()
        }
        "blocky-status" if d.contains("not active") => {
            tr("The service blocky.service is stopped; the DNS proxy that is set up is not active.")
                .into()
        }
        "blocky-status" if d.contains("unreachable") => {
            tr("Blocky is active, but it does not answer.").into()
        }
        "blocky-status" if d.contains("blocking enabled") => {
            tr("Blocky proxy active with encrypted DNS and local filtering running.").into()
        }
        "blocky-api" => {
            tr("Any program can pause it, because an older version of Security set it up.").into()
        }
        "dns-leaks" if d.contains("System DHCP mode active") => {
            tr("DHCP mode of the router active; DNS lookups go out unencrypted through the local network.")
                .into()
        }
        "dns-leaks" if d.contains("Per-link DNS") => {
            trf!(
                "DNS servers per interface were found outside the encrypted DNS: {servers}",
                servers = d.trim_start_matches("Per-link DNS detected:").trim()
            )
        }
        "dns-leaks" if d.contains("not pointing solely") => {
            tr("The global DNS of systemd-resolved does not point only to the encrypted resolver that is set up.")
                .into()
        }
        "dns-leaks" if d.contains("exclusively using encrypted DoT") => {
            tr("Global DNS encrypted with direct DoT, without leaks to the internet provider.").into()
        }
        "dns-leaks" if d.contains("Global DNS exclusively") => {
            tr("Global DNS sent only to Blocky, without leaks to the provider.").into()
        }
        "warp-tunnel" if check.status == Severity::Ok || d.contains("is UP") => {
            tr("WireGuard tunnel active and protected.").into()
        }
        "warp-tunnel" if d.contains("inactive") => {
            tr("The Cloudflare WARP WireGuard tunnel is inactive (your real IP address is visible).").into()
        }
        "chrony-nts" if d.contains("synchronizing") => {
            tr("Clock protected with NTS: synchronizing the time in the background (it can take a few minutes).")
                .into()
        }
        "chrony-nts" if d.contains("cannot reach") || d.contains("not yet locked") => {
            tr("Chrony NTS is set up, but it cannot reach the secure time servers.")
                .into()
        }
        "chrony-nts" if d.contains("not using NTS") => {
            tr("Secure time synchronization (Chrony NTS) is not turned on.").into()
        }
        "chrony-nts" if d.contains("synchronized") => {
            tr("Clock synchronized with servers authenticated by TLS (NTS).").into()
        }
        "opensnitch-daemon" if d.contains("nobody asks") => {
            tr("The firewall is on, but nobody asks about the new connections.").into()
        }
        "opensnitch-daemon" if d.contains("before the first setup") => {
            tr("The firewall lets everything through until you choose how to protect this computer.")
                .into()
        }
        "opensnitch-daemon" if d.contains("STOPPED") => {
            tr("The firewall is off: any application can connect to anything.").into()
        }
        "opensnitch-policy" if d.contains("is stopped") => {
            tr("The firewall is off, so it does not decide anything.").into()
        }
        "opensnitch-policy" if d.starts_with("DefaultAction is `allow`") => {
            tr("When nobody answers, the firewall lets them through.").into()
        }
        "opensnitch-warp-excl" if check.status == Severity::Critical => {
            tr("The firewall does not let the VPN out, which will not connect while new connections are blocked.")
                .into()
        }
        "firewalld-zone" if d.starts_with("Default zone is") && d.contains("(expected") => {
            tr("Other computers on the network can reach some services of this one.").into()
        }
        "secure-boot" if check.status == Severity::Critical => {
            tr("The board does not check what starts the computer.").into()
        }
        "secure-boot" if check.status == Severity::Warn => {
            tr("The board lets anybody change the keys that it trusts.").into()
        }
        "kernel-lockdown" if check.status == Severity::Warn => {
            tr("A program with administrator permissions can change the running kernel.").into()
        }
        "selinux" if d.contains("`Permissive`") => {
            tr("SELinux only writes down what programs should not do, but lets them.").into()
        }
        "sysctl-hardening" if check.status == Severity::Warn => {
            tr("Some settings of the kernel tell programs more than they need, or trust the network too much.")
                .into()
        }
        "kernel-kargs" if d.starts_with("Staged") => {
            tr("They are ready, and will be turned on when the computer restarts.").into()
        }
        "kernel-kargs" if check.status == Severity::Warn => {
            tr("The kernel does not erase its own memory before using it again.").into()
        }
        "webrtc-guards" if check.status == Severity::Warn => {
            tr("With a VPN, a website can still find out your real address through video calls (WebRTC).")
                .into()
        }
        "game-sandbox" if check.status == Severity::Warn => {
            tr("The command that opens a program without access to your files is missing.").into()
        }
        "coredumps-disabled" if check.status == Severity::Ok => {
            tr("It is not saved, so what the program had open does not end up on the disk.").into()
        }
        "coredumps-disabled" => {
            tr("A copy of it can end up on the disk, with passwords or with what was open from your vaults.")
                .into()
        }
        "vault-inventory" if check.status == Severity::NotApplicable => {
            tr("There are none yet. They are optional.").into()
        }
        "flatpak-browsers" if d.contains("No Flatpak browser") => {
            tr("There is no Flatpak browser installed.").into()
        }
        _ => check.detail.clone(),
    }
}

/// Plain remediation hint for non-technical users when a check has a remediation.
pub fn check_remediation(check: &CheckResult) -> Option<String> {
    let rem = check.remediation.as_deref().filter(|s| !s.is_empty())?;
    let d = check.detail.as_str();
    let translated = match check.id.as_str() {
        "chrony-nts" if d.contains("cannot reach") || d.contains("not yet locked") => tr(
            "Check your internet connection, or whether the firewall blocks time synchronization.",
        ),
        "blocky-status" if d.contains("PAUSED") => {
            tr("Resume the Blocky block from the DNS section or with the quick button.")
        }
        "blocky-status" if d.contains("System DHCP") => {
            tr("Switch to Blocky or direct DoT in “DNS and filtering” to encrypt the lookups.")
        }
        "blocky-api" => tr("Fix it here: from then on, pausing it asks for the password."),
        "dns-leaks" if d.contains("System DHCP") => tr(
            "Choose Blocky or direct DoT in “DNS and filtering” when you leave the captive portal.",
        ),
        "warp-tunnel" if check.status != Severity::Ok && d.contains("inactive") => {
            tr("Turn on the WARP tunnel from the VPN section or with the quick button.")
        }
        "opensnitch-daemon" if d.contains("nobody asks") => {
            tr("Sign out and back in, so that the monitor of Security starts again.")
        }
        "opensnitch-daemon" if d.contains("before the first setup") => {
            tr("Choose it from the Firewall section.")
        }
        "opensnitch-daemon" if d.contains("STOPPED") => tr("Turn it on in the Firewall section."),
        "opensnitch-policy" if d.starts_with("DefaultAction is `allow`") => {
            tr("When your usual applications have their rules, choose to block them.")
        }
        "opensnitch-warp-excl" if check.status == Severity::Critical => {
            tr("Set up the VPN again from Security, which tells the firewall about it.")
        }
        "firewalld-zone" if d.starts_with("Default zone is") && d.contains("(expected") => {
            tr("Use a zone that ignores what has not been asked for, such as “drop”.")
        }
        "secure-boot" => tr("Turn on Secure Boot in the settings of the board (UEFI)."),
        "kernel-lockdown" => tr("It is turned on by itself with Secure Boot."),
        "nvidia-signing" => {
            tr("Sign the driver with a key of your own, and add that key to the board (MOK).")
        }
        "nvidia-flatpak-gl" => tr(
            "Install the one that goes with that of the system, and open the applications again.",
        ),
        "selinux" if d.contains("`Permissive`") => tr(
            "Turn it on. If any program stops working, look for it in the journal of the system.",
        ),
        "sysctl-hardening" => tr("Apply the recommended settings."),
        "kernel-kargs" if d.starts_with("Staged") => tr("Restart when it suits you."),
        "kernel-kargs" => tr("Add them to the startup. They are turned on at the next restart."),
        "chrony-nts" => tr("Use time servers that prove who they are."),
        "flatpak-browsers" => {
            tr("Leave them only the downloads folder, and the modern window system (Wayland).")
        }
        "flatpak-apps" => tr("Leave them only the downloads folder."),
        "webrtc-guards" => tr("Add the setting that prevents it to Firefox and Chromium."),
        "game-sandbox" => tr("Install the command “juego-aislado” in your account."),
        "coredumps-disabled" => {
            tr("Turn the copies off. The reports of a crash will have less detail.")
        }
        _ => rem,
    };
    Some(translated.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_checks_consistently_across_sections() {
        assert_eq!(check_target_page("network-dns", "blocky-status"), "dns");
        assert_eq!(check_target_page("network-dns", "warp-tunnel"), "vpn");
        assert_eq!(check_target_page("network-dns", "chrony-nts"), "system");
        assert_eq!(
            check_target_page("firewalls", "opensnitch-daemon"),
            "opensnitch"
        );
        assert_eq!(check_target_page("system-updates", "selinux"), "system");
        assert_eq!(check_target_page("vaults", "vault-autolock"), "vaults");
        assert_eq!(
            check_target_page("system-updates", "coredumps-disabled"),
            "system"
        );
        assert_eq!(shield_target_page("isolation"), "system");
    }

    #[test]
    fn active_warp_with_inactive_bypass_slice_is_not_reported_inactive() {
        let active = CheckResult::ok(
            "warp-tunnel",
            "Cloudflare WARP Tunnel (WireGuard)",
            "Interface `warp` is UP via wg-quick@warp.service; vpnbypass.slice inactive",
            25,
        );
        assert_eq!(
            check_detail(&active),
            "WireGuard tunnel active and protected."
        );
        assert!(check_remediation(&active).is_none());

        let inactive = CheckResult::warn(
            "warp-tunnel",
            "Cloudflare WARP Tunnel (WireGuard)",
            "wg-quick@warp.service is inactive or interface `warp` is down (real IP exposed)",
            "Enable tunnel",
            25,
        );
        assert!(check_detail(&inactive).contains("inactive"));
        assert!(check_remediation(&inactive).is_some());
    }

    #[test]
    fn translates_chrony_states_without_raw_cli_commands() {
        let syncing = CheckResult::ok(
            "chrony-nts",
            "Authenticated Time Sync (Chrony NTS)",
            "chronyd.service active with NTS configured in `/etc/chrony.conf` (synchronizing with TLS-authenticated servers)",
            25,
        );
        assert!(check_detail(&syncing).contains("synchronizing"));
        assert!(check_remediation(&syncing).is_none());

        let unreachable = CheckResult::warn(
            "chrony-nts",
            "Authenticated Time Sync (Chrony NTS)",
            "chronyd.service configured with NTS in `/etc/chrony.conf` but cannot reach any NTS time server",
            "Check internet connectivity or firewall rules for NTS (TCP 4460 / UDP 123)",
            25,
        );
        assert!(check_detail(&unreachable).contains("cannot reach"));
        let rem = check_remediation(&unreachable).unwrap();
        assert!(rem.contains("internet connection"));
        assert!(!rem.contains("chronyc"));
    }
}
