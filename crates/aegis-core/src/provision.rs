use crate::model::{ProvisionStatus, ProvisionStep, Severity, SystemSnapshot};

/// Modular v2 Provisioning Blueprint.
/// Translates the live `SystemSnapshot` into a declarative dry-run plan for new
/// installations of your custom Linux distribution, encoding hard-won production lessons.
pub fn build_provision_plan(snapshot: &SystemSnapshot) -> Vec<ProvisionStep> {
    let check_ok = |shield_id: &str, check_id: &str| -> bool {
        snapshot
            .shields
            .iter()
            .find(|s| s.id == shield_id)
            .and_then(|s| s.checks.iter().find(|c| c.id == check_id))
            .map(|c| c.status == Severity::Ok)
            .unwrap_or(false)
    };

    vec![
        ProvisionStep {
            id: "prov-blocky".into(),
            module: "network-dns".into(),
            title: "Encrypted DNS Proxy (Blocky Quadlet + Quad9/DNS4EU + HaGeZi PRO++/TIF)".into(),
            status: if check_ok("network-dns", "blocky-status") && check_ok("network-dns", "dns-leaks") {
                ProvisionStatus::Applied
            } else {
                ProvisionStatus::Pending
            },
            summary: "Rootful Podman Quadlet on 127.0.0.1:5354 with connectIPVersion=v4, NetworkManager dns=none + systemd-resolved=false, and wildcard/*-onlydomains.txt.".into(),
            lesson_note: Some("Must set systemd-resolved=false in NetworkManager and run resolvectl revert on active links to eliminate DHCP ISP DNS leaks.".into()),
        },
        ProvisionStep {
            id: "prov-warp".into(),
            module: "network-dns".into(),
            title: "Cloudflare WARP WireGuard + Interface-Agnostic cgroupv2 Bypass".into(),
            status: if check_ok("network-dns", "warp-tunnel") {
                ProvisionStatus::Applied
            } else {
                ProvisionStatus::Pending
            },
            summary: "Native wg-quick@warp (no DNS= line), vpnbypass.slice + nftables fwmark 0xca6c + masquerade + MSS clamping, and NetworkManager dispatcher auto-restart on link switch.".into(),
            lesson_note: Some("Dispatcher restarts wg-quick@warp with flock when switching Ethernet ports or Wi-Fi; qBittorrent runs as a rootless Podman Quadlet inside vpnbypass.slice with localhost-only WebUI (127.0.0.1:8080).".into()),
        },
        ProvisionStep {
            id: "prov-chrony-nts".into(),
            module: "network-dns".into(),
            title: "Authenticated Time Sync (Chrony NTS)".into(),
            status: if check_ok("network-dns", "chrony-nts") {
                ProvisionStatus::Applied
            } else {
                ProvisionStatus::Pending
            },
            summary: "TLS-authenticated NTS pools (Cloudflare, PTB, Netnod), DHCP NTP disabled, client-only port 0.".into(),
            lesson_note: None,
        },
        ProvisionStep {
            id: "prov-firewalld".into(),
            module: "firewalls".into(),
            title: "Inbound firewalld Drop Zone + Permanent Podman Trusted Source".into(),
            status: if check_ok("firewalls", "firewalld-zone") {
                ProvisionStatus::Applied
            } else {
                ProvisionStatus::Pending
            },
            summary: "Default zone `drop`, permanent `10.88.0.0/16` in `trusted`, explicit allow for qBittorrent (18730) & LAN KDE Connect.".into(),
            lesson_note: Some("Adding 10.88.0.0/16 permanently to `trusted` prevents `firewall-cmd --reload` from cutting Blocky container egress.".into()),
        },
        ProvisionStep {
            id: "prov-opensnitch".into(),
            module: "firewalls".into(),
            title: "Outbound eBPF Firewall (OpenSnitch v1.8.0 + WARP Exclusion + Deny Mode)".into(),
            status: if check_ok("firewalls", "opensnitch-daemon")
                && check_ok("firewalls", "opensnitch-policy")
                && check_ok("firewalls", "opensnitch-warp-excl")
            {
                ProvisionStatus::Applied
            } else {
                ProvisionStatus::Pending
            },
            summary: "eBPF + nftables outbound firewall in strict `deny` mode with system-fw.json exclusion for WARP outer UDP (162.159.192.1:2408) and localhost.".into(),
            lesson_note: Some("CRITICAL: Always enable WARP outer UDP exclusion (162.159.192.1:2408) in system-fw.json BEFORE switching DefaultAction to `deny`.".into()),
        },
        ProvisionStep {
            id: "prov-vaults".into(),
            module: "vaults".into(),
            title: "Encrypted Plasma Vault + Auto-Lock Daemon + Coredump Disable".into(),
            status: if check_ok("vaults", "vault-autolock") && check_ok("vaults", "coredumps-disabled") {
                ProvisionStatus::Applied
            } else {
                ProvisionStatus::Pending
            },
            summary: "gocryptfs vault for browser/messaging profiles, KDE D-Bus auto-unlock launchers, vault-autolockd st_dev monitor + KDE widget, and Storage=none coredumps.".into(),
            lesson_note: None,
        },
        ProvisionStep {
            id: "prov-flatpaks".into(),
            module: "isolation".into(),
            title: "Hardened Flatpak Browsers, Apps & Game Bubblewrap Sandbox".into(),
            status: if check_ok("isolation", "flatpak-browsers")
                && check_ok("isolation", "webrtc-guards")
                && check_ok("isolation", "game-sandbox")
            {
                ProvisionStatus::Applied
            } else {
                ProvisionStatus::Pending
            },
            summary: "Firefox & Chromium Flatpaks restricted to Wayland + dri + own vault subpath (!home, !host, !x11), WebRTC anti-leak flags/policies, and bwrap game sandbox.".into(),
            lesson_note: None,
        },
        ProvisionStep {
            id: "prov-kernel-sb".into(),
            module: "hardware-firmware".into(),
            title: "Secure Boot + Signed Out-of-Tree Drivers + Kernel Hardening".into(),
            status: if check_ok("hardware-firmware", "secure-boot")
                && check_ok("system-updates", "sysctl-hardening")
                && check_ok("system-updates", "kernel-kargs")
            {
                ProvisionStatus::Applied
            } else {
                ProvisionStatus::Manual
            },
            summary: "sbctl keys (--microsoft) + akmods MOK signing, sysctl (ptrace_scope=1, kptr_restrict=2, suid_dumpable=0), kargs (init_on_alloc=1, slab_nomerge), and unattended update timers.".into(),
            lesson_note: Some("On enterprise HP/Dell/Lenovo boards exposing /sys/class/firmware-attributes, v2 can also toggle BIOS security settings directly via fwupd.".into()),
        },
    ]
}
