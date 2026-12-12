use aegis_core::AegisEngine;
use aegis_core::config::AegisConfig;
use aegis_core::env::SystemEnv;
use aegis_core::model::{DistroKind, InboundFirewall, MacSystem, Severity, SystemSnapshot};
use aegis_core::provisioner::{AegisProvisioner, ProvisionOptions};
use aegis_core::shields::firewalls::check_opensnitch_warp_exclusion;
use aegis_core::sys::CmdOutput;
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

static SIM_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
struct FirewalldState {
    default_zone_perm: String,
    default_zone_run: String,
    sources_perm: BTreeMap<String, BTreeSet<String>>,
    sources_run: BTreeMap<String, BTreeSet<String>>,
    ifaces_perm: BTreeMap<String, BTreeSet<String>>,
    ifaces_run: BTreeMap<String, BTreeSet<String>>,
    ports_perm: BTreeMap<String, BTreeSet<String>>,
    ports_run: BTreeMap<String, BTreeSet<String>>,
    rich_perm: BTreeMap<String, BTreeSet<String>>,
    rich_run: BTreeMap<String, BTreeSet<String>>,
}

impl Default for FirewalldState {
    fn default() -> Self {
        let mut ifaces = BTreeMap::new();
        let mut pub_if = BTreeSet::new();
        pub_if.insert("enp7s0".into());
        ifaces.insert("public".into(), pub_if);

        Self {
            default_zone_perm: "public".into(),
            default_zone_run: "public".into(),
            sources_perm: BTreeMap::new(),
            sources_run: BTreeMap::new(),
            ifaces_perm: ifaces.clone(),
            ifaces_run: ifaces,
            ports_perm: BTreeMap::new(),
            ports_run: BTreeMap::new(),
            rich_perm: BTreeMap::new(),
            rich_run: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct SimState {
    available_cmds: HashSet<String>,
    active_sys_units: HashSet<String>,
    enabled_sys_units: HashSet<String>,
    active_user_units: HashSet<String>,
    enabled_user_units: HashSet<String>,
    layered_ostree_packages: BTreeSet<String>,
    installed_packages: BTreeSet<String>,
    staged_kargs: Vec<String>,
    booted_kargs: Vec<String>,
    firewalld: FirewalldState,
    ufw_enabled: bool,
    ufw_default_in: String,
    ufw_default_out: String,
    ufw_rules: Vec<String>,
    nft_ruleset_loaded: bool,
    reverted_ifaces: HashSet<String>,
    warp_bypass_up: bool,
    flatpak_apps: BTreeSet<String>,
    flatpak_runtimes: BTreeSet<String>,
    flatpak_overrides: BTreeMap<String, Vec<String>>,
    has_nvidia_gpu: bool,
    pending_reboot: bool,
    command_log: Vec<String>,
}

struct SimLinuxEnv {
    root_dir: PathBuf,
    distro: DistroKind,
    user: String,
    home: PathBuf,
    uid: u32,
    state: Mutex<SimState>,
}

impl Drop for SimLinuxEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root_dir);
    }
}

impl SimLinuxEnv {
    fn new(distro: DistroKind) -> Self {
        let seq = SIM_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root_dir = std::env::temp_dir().join(format!("aegis-sim-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root_dir);
        fs::create_dir_all(&root_dir).expect("create sim root");

        let user = "alberto".to_string();
        let home = match distro {
            DistroKind::FedoraKinoite | DistroKind::Bluefin => {
                PathBuf::from(format!("/var/home/{user}"))
            }
            _ => PathBuf::from(format!("/home/{user}")),
        };

        let mut available_cmds: HashSet<String> = [
            "systemctl",
            "podman",
            "flatpak",
            "bwrap",
            "wg",
            "ip",
            "resolvectl",
            "dig",
            "chronyc",
            "sysctl",
            "mokutil",
            "loginctl",
            "pgrep",
            "id",
            "hostname",
            "lsmod",
            "modinfo",
            "fwupdmgr",
            "findmnt",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        match distro {
            DistroKind::FedoraKinoite => {
                available_cmds.extend(
                    ["rpm-ostree", "firewall-cmd", "getenforce", "opensnitchd"]
                        .into_iter()
                        .map(str::to_string),
                );
            }
            DistroKind::FedoraWorkstation => {
                available_cmds.extend(
                    [
                        "dnf5",
                        "dnf",
                        "grubby",
                        "firewall-cmd",
                        "getenforce",
                        "opensnitchd",
                    ]
                    .into_iter()
                    .map(str::to_string),
                );
            }
            DistroKind::Ubuntu => {
                available_cmds.extend(
                    ["apt-get", "update-grub", "ufw", "aa-status", "opensnitchd"]
                        .into_iter()
                        .map(str::to_string),
                );
            }
            DistroKind::CachyOs => {
                available_cmds.extend(
                    ["pacman", "sdboot-manage", "ufw", "opensnitchd"]
                        .into_iter()
                        .map(str::to_string),
                );
            }
            DistroKind::Bluefin => {
                // Bluefin Dakota (bootc + composefs): NO rpm-ostree, NO dnf/dnf5!
                // opensnitchd is not baked into base image until Containerfile.aegis rebuild/reboot.
                available_cmds.extend(["bootc", "nft"].into_iter().map(str::to_string));
            }
            DistroKind::Unknown => {}
        }

        let mut flatpak_runtimes = BTreeSet::new();
        let has_nvidia_gpu = distro == DistroKind::FedoraKinoite;
        if has_nvidia_gpu {
            flatpak_runtimes.insert("org.freedesktop.Platform.GL.nvidia-620-73-04".into());
        } else {
            flatpak_runtimes.insert("org.freedesktop.Platform.GL.default".into());
        }

        let flatpak_apps: BTreeSet<String> = [
            "org.mozilla.firefox",
            "org.chromium.Chromium",
            "org.qbittorrent.qBittorrent",
            "com.valvesoftware.Steam",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        let mut active_sys_units: HashSet<String> =
            ["NetworkManager.service", "systemd-resolved.service"]
                .into_iter()
                .map(str::to_string)
                .collect();
        match distro {
            DistroKind::FedoraKinoite | DistroKind::FedoraWorkstation => {
                active_sys_units.insert("firewalld.service".into());
            }
            DistroKind::Ubuntu => {
                active_sys_units.insert("chrony.service".into());
            }
            DistroKind::CachyOs => {
                active_sys_units.insert("chronyd.service".into());
            }
            DistroKind::Bluefin | DistroKind::Unknown => {
                active_sys_units.insert("chronyd.service".into());
            }
        }

        let sim = Self {
            root_dir,
            distro,
            user,
            home,
            uid: 1000,
            state: Mutex::new(SimState {
                available_cmds,
                active_sys_units,
                enabled_sys_units: HashSet::new(),
                active_user_units: HashSet::new(),
                enabled_user_units: HashSet::new(),
                layered_ostree_packages: BTreeSet::new(),
                installed_packages: BTreeSet::new(),
                staged_kargs: Vec::new(),
                booted_kargs: vec![
                    "BOOT_IMAGE=/vmlinuz-6.19.11".into(),
                    "ro".into(),
                    "quiet".into(),
                ],
                firewalld: FirewalldState::default(),
                ufw_enabled: false,
                ufw_default_in: "allow".into(),
                ufw_default_out: "allow".into(),
                ufw_rules: Vec::new(),
                nft_ruleset_loaded: false,
                reverted_ifaces: HashSet::new(),
                warp_bypass_up: false,
                flatpak_apps,
                flatpak_runtimes,
                flatpak_overrides: BTreeMap::new(),
                has_nvidia_gpu,
                pending_reboot: false,
                command_log: Vec::new(),
            }),
        };

        sim.seed_fresh_distro_fs();
        sim
    }

    fn seed_fresh_distro_fs(&self) {
        // Common baseline hardware/network/proc paths
        self.write_file(Path::new("/sys/class/net/enp7s0/operstate"), "up\n", 0o644)
            .unwrap();
        self.write_file(Path::new("/sys/class/net/lo/operstate"), "unknown\n", 0o644)
            .unwrap();
        self.write_file(
            Path::new("/sys/kernel/security/lockdown"),
            "none [integrity] confidentiality\n",
            0o644,
        )
        .unwrap();
        self.write_file(
            Path::new("/sys/class/tpm/tpm0/tpm_version_major"),
            "2\n",
            0o644,
        )
        .unwrap();
        self.write_file(
            Path::new("/sys/devices/virtual/dmi/id/sys_vendor"),
            "System manufacturer\n",
            0o644,
        )
        .unwrap();
        self.write_file(
            Path::new("/sys/devices/virtual/dmi/id/product_name"),
            "Aegis Reference Workstation\n",
            0o644,
        )
        .unwrap();
        self.write_file(
            Path::new("/sys/devices/virtual/dmi/id/bios_version"),
            "2026.04\n",
            0o644,
        )
        .unwrap();
        self.write_file(
            Path::new("/proc/cmdline"),
            "BOOT_IMAGE=/vmlinuz-6.19.11 ro quiet\n",
            0o644,
        )
        .unwrap();
        self.write_file(
            Path::new("/proc/mounts"),
            "tmpfs /tmp tmpfs rw 0 0\n",
            0o644,
        )
        .unwrap();
        self.write_file(
            Path::new("/etc/resolv.conf"),
            "nameserver 192.168.1.1\n",
            0o644,
        )
        .unwrap();

        // Unhardened initial sysctls (so before-bootstrap audit scores low)
        for (k, v) in [
            ("net/ipv4/conf/all/rp_filter", "0"),
            ("net/ipv4/conf/default/rp_filter", "0"),
            ("net/ipv4/tcp_syncookies", "1"),
            ("net/ipv4/conf/all/accept_redirects", "1"),
            ("net/ipv4/conf/default/accept_redirects", "1"),
            ("net/ipv6/conf/all/accept_redirects", "1"),
            ("net/ipv4/conf/all/send_redirects", "1"),
            ("net/ipv4/conf/all/log_martians", "0"),
            ("kernel/kptr_restrict", "0"),
            ("kernel/dmesg_restrict", "0"),
            ("kernel/unprivileged_bpf_disabled", "0"),
            ("kernel/yama/ptrace_scope", "0"),
            ("kernel/sysrq", "1"),
            ("kernel/kexec_load_disabled", "0"),
            ("kernel/core_pattern", "core"),
            ("fs/suid_dumpable", "2"),
            ("fs/protected_hardlinks", "0"),
            ("fs/protected_symlinks", "0"),
            ("net/core/bpf_jit_harden", "0"),
        ] {
            self.write_file(
                Path::new(&format!("/proc/sys/{k}")),
                &format!("{v}\n"),
                0o644,
            )
            .unwrap();
        }

        // Seed home directory so user units/scripts/Flatpak paths resolve cleanly
        self.write_file(&self.home.join(".bashrc"), "# initial user shell\n", 0o644)
            .unwrap();

        match self.distro {
            DistroKind::FedoraKinoite => {
                self.write_file(
                    Path::new("/etc/os-release"),
                    "NAME=\"Fedora Linux\"\nVERSION=\"45 (Kinoite)\"\nID=fedora\nVARIANT_ID=kinoite\nPRETTY_NAME=\"Fedora Linux 45 (Kinoite)\"\n",
                    0o644,
                )
                .unwrap();
                self.write_file(Path::new("/run/ostree-booted"), "", 0o644)
                    .unwrap();
                self.write_file(Path::new("/sys/fs/selinux/enforce"), "1\n", 0o644)
                    .unwrap();
                self.write_file(
                    Path::new("/sys/kernel/security/lsm"),
                    "lockdown,capability,yama,selinux,bpf\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/etc/chrony.conf"),
                    "pool 2.fedora.pool.ntp.org iburst\ndriftfile /var/lib/chrony/drift\n",
                    0o644,
                )
                .unwrap();
                // Simulated NVIDIA RTX 2080 Ti host driver + signed module
                self.write_file(
                    Path::new("/sys/class/drm/card0/device/vendor"),
                    "0x10de\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/sys/module/nvidia/version"),
                    "620.73.04\n",
                    0o644,
                )
                .unwrap();
            }
            DistroKind::FedoraWorkstation => {
                self.write_file(
                    Path::new("/etc/os-release"),
                    "NAME=\"Fedora Linux\"\nVERSION=\"45 (Workstation Edition)\"\nID=fedora\nVARIANT_ID=workstation\nPRETTY_NAME=\"Fedora Linux 45 (Workstation Edition)\"\n",
                    0o644,
                )
                .unwrap();
                self.write_file(Path::new("/sys/fs/selinux/enforce"), "1\n", 0o644)
                    .unwrap();
                self.write_file(
                    Path::new("/sys/kernel/security/lsm"),
                    "lockdown,capability,yama,selinux,bpf\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/etc/chrony.conf"),
                    "pool 2.fedora.pool.ntp.org iburst\ndriftfile /var/lib/chrony/drift\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/etc/default/grub"),
                    "GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX=\"rhgb quiet\"\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/sys/class/drm/card0/device/vendor"),
                    "0x1002\n",
                    0o644,
                )
                .unwrap();
            }
            DistroKind::Ubuntu => {
                self.write_file(
                    Path::new("/etc/os-release"),
                    "NAME=\"Ubuntu\"\nVERSION=\"24.04.2 LTS (Noble Numbat)\"\nID=ubuntu\nID_LIKE=debian\nPRETTY_NAME=\"Ubuntu 24.04.2 LTS\"\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/sys/module/apparmor/parameters/enabled"),
                    "Y\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/sys/kernel/security/lsm"),
                    "lockdown,capability,landlock,yama,apparmor\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/etc/chrony/chrony.conf"),
                    "pool ntp.ubuntu.com iburst\ndriftfile /var/lib/chrony/chrony.drift\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/etc/default/grub"),
                    "GRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash\"\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/sys/class/drm/card0/device/vendor"),
                    "0x8086\n",
                    0o644,
                )
                .unwrap();
            }
            DistroKind::CachyOs => {
                self.write_file(
                    Path::new("/etc/os-release"),
                    "NAME=\"CachyOS Linux\"\nID=cachyos\nID_LIKE=arch\nPRETTY_NAME=\"CachyOS Linux\"\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/sys/module/apparmor/parameters/enabled"),
                    "Y\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/sys/kernel/security/lsm"),
                    "lockdown,capability,landlock,yama,apparmor,bpf\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/etc/chrony.conf"),
                    "pool 2.arch.pool.ntp.org iburst\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/etc/sdboot-manage.conf"),
                    "LINUX_OPTIONS=\"quiet splash rw\"\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/sys/class/drm/card0/device/vendor"),
                    "0x1002\n",
                    0o644,
                )
                .unwrap();
            }
            DistroKind::Bluefin => {
                self.write_file(
                    Path::new("/etc/os-release"),
                    "NAME=\"Bluefin\"\nID=bluefin\nVARIANT_ID=dakota\nIMAGE_ID=bluefin-dakota\nPRETTY_NAME=\"Bluefin Dakota (bootc)\"\n",
                    0o644,
                )
                .unwrap();
                self.write_file(Path::new("/run/bootc"), "", 0o644).unwrap();
                self.write_file(Path::new("/sys/fs/selinux/enforce"), "1\n", 0o644)
                    .unwrap();
                self.write_file(
                    Path::new("/sys/kernel/security/lsm"),
                    "lockdown,capability,yama,selinux,bpf\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/etc/chrony.conf"),
                    "pool time.cloudflare.com iburst\n",
                    0o644,
                )
                .unwrap();
                self.write_file(
                    Path::new("/sys/class/drm/card0/device/vendor"),
                    "0x8086\n",
                    0o644,
                )
                .unwrap();
            }
            DistroKind::Unknown => {}
        }
    }

    fn command_log(&self) -> Vec<String> {
        self.state.lock().unwrap().command_log.clone()
    }

    fn simulate_reboot(&self) {
        let mut st = self.state.lock().unwrap();
        st.pending_reboot = false;

        // Collect kargs per distro bootloader/image model
        let mut new_kargs = vec![
            "BOOT_IMAGE=/vmlinuz-6.19.11".into(),
            "ro".into(),
            "quiet".into(),
        ];
        let extra: Vec<String> = match self.distro {
            DistroKind::FedoraKinoite => st.staged_kargs.clone(),
            DistroKind::FedoraWorkstation => st.staged_kargs.clone(),
            DistroKind::Ubuntu => {
                let mut v = Vec::new();
                if let Ok(cfg) =
                    self.read_file(Path::new("/etc/default/grub.d/99-aegis-hardening.cfg"))
                {
                    for tok in ["init_on_alloc=1", "slab_nomerge"] {
                        if cfg.contains(tok) {
                            v.push(tok.into());
                        }
                    }
                }
                v
            }
            DistroKind::CachyOs => {
                let mut v = Vec::new();
                if let Ok(cfg) = self.read_file(Path::new("/etc/sdboot-manage.conf")) {
                    for tok in ["init_on_alloc=1", "slab_nomerge"] {
                        if cfg.contains(tok) {
                            v.push(tok.into());
                        }
                    }
                }
                v
            }
            DistroKind::Bluefin => {
                let mut v = Vec::new();
                if let Ok(cfg) =
                    self.read_file(Path::new("/etc/kernel/cmdline.d/10-aegis-hardening.conf"))
                {
                    for tok in ["init_on_alloc=1", "slab_nomerge"] {
                        if cfg.contains(tok) {
                            v.push(tok.into());
                        }
                    }
                }
                if self.path_exists(Path::new("/etc/aegis/bootc/Containerfile.aegis")) {
                    st.available_cmds.insert("opensnitchd".into());
                    if self.path_exists(Path::new("/etc/opensnitchd/default-config.json")) {
                        st.active_sys_units.insert("opensnitch.service".into());
                        st.enabled_sys_units.insert("opensnitch.service".into());
                    }
                }
                v
            }
            DistroKind::Unknown => Vec::new(),
        };

        for k in extra {
            if !new_kargs.contains(&k) {
                new_kargs.push(k);
            }
        }
        st.booted_kargs = new_kargs.clone();
        let cmdline = new_kargs.join(" ");
        drop(st);

        self.write_file(Path::new("/proc/cmdline"), &format!("{cmdline}\n"), 0o644)
            .unwrap();
        self.apply_sysctl_files();
    }

    fn apply_sysctl_files(&self) {
        if let Ok(text) = self.read_file(Path::new("/etc/sysctl.d/99-hardening.conf")) {
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = trimmed.split_once('=') {
                    let key = k.trim().replace('.', "/");
                    let val = v.trim();
                    let _ = self.write_file(
                        Path::new(&format!("/proc/sys/{key}")),
                        &format!("{val}\n"),
                        0o644,
                    );
                }
            }
        }
        // Core pattern disabled when coredump 10-disable.conf exists
        if self.path_exists(Path::new("/etc/systemd/coredump.conf.d/10-disable.conf")) {
            let _ = self.write_file(
                Path::new("/proc/sys/kernel/core_pattern"),
                "|/bin/false\n",
                0o644,
            );
        }
    }

    fn has_dns_leak(&self, st: &SimState) -> bool {
        let nm = self
            .read_file(Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf"))
            .unwrap_or_default();
        let nm_ok = nm.contains("dns=none") && nm.contains("systemd-resolved=false");

        let resolved = self
            .read_file(Path::new("/etc/systemd/resolved.conf.d/10-blocky.conf"))
            .unwrap_or_default();
        let resolved_ok = resolved.contains("127.0.0.1:5354");

        let resolv_ok = self.is_symlink(Path::new("/etc/resolv.conf"))
            || self
                .read_file(Path::new("/etc/resolv.conf"))
                .map(|c| c.contains("127.0.0.53") || c.contains("127.0.0.1"))
                .unwrap_or(false);

        let reverted = st.reverted_ifaces.contains("enp7s0");

        !(nm_ok
            && resolved_ok
            && resolv_ok
            && reverted
            && st.active_sys_units.contains("systemd-resolved.service"))
    }

    fn is_blocky_reachable(&self, st: &SimState) -> bool {
        if !st.active_sys_units.contains("blocky.service") {
            return false;
        }
        let has_selinux = matches!(
            self.distro,
            DistroKind::FedoraKinoite | DistroKind::FedoraWorkstation
        );
        if has_selinux {
            let quadlet = self
                .read_file(Path::new("/etc/containers/systemd/blocky.container"))
                .unwrap_or_default();
            if !quadlet.contains(":ro,Z") {
                return false;
            }
        }
        if st.active_sys_units.contains("firewalld.service") {
            let trusted_ok = st
                .firewalld
                .sources_run
                .get("trusted")
                .map(|s| s.contains("10.88.0.0/16"))
                .unwrap_or(false);
            if !trusted_ok {
                return false;
            }
        }
        true
    }

    fn is_warp_allowed_by_opensnitch(&self, st: &SimState) -> bool {
        if !st.active_sys_units.contains("opensnitch.service") {
            return true;
        }
        let def_cfg = self
            .read_file(Path::new("/etc/opensnitchd/default-config.json"))
            .unwrap_or_default();
        let default_is_deny = serde_json::from_str::<serde_json::Value>(&def_cfg)
            .ok()
            .and_then(|v| {
                v.get("DefaultAction")
                    .and_then(|a| a.as_str())
                    .map(str::to_string)
            })
            .map(|a| a.eq_ignore_ascii_case("deny"))
            .unwrap_or(false);
        if !default_is_deny {
            return true;
        }
        let sys_fw = self
            .read_file(Path::new("/etc/opensnitchd/system-fw.json"))
            .unwrap_or_default();
        check_opensnitch_warp_exclusion(&sys_fw, "162.159.192.1", "2408")
    }

    fn ok_out(&self, stdout: impl Into<String>) -> Result<CmdOutput> {
        Ok(CmdOutput {
            success: true,
            code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        })
    }

    fn fail_out(&self, code: i32, stderr: impl Into<String>) -> Result<CmdOutput> {
        Ok(CmdOutput {
            success: false,
            code,
            stdout: String::new(),
            stderr: stderr.into(),
        })
    }

    fn handle_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput> {
        {
            let mut st = self.state.lock().unwrap();
            let entry = if args.is_empty() {
                program.to_string()
            } else {
                format!("{program} {}", args.join(" "))
            };
            st.command_log.push(entry);

            // Enforce Bluefin Dakota ban on rpm-ostree & dnf
            if self.distro == DistroKind::Bluefin
                && matches!(program, "rpm-ostree" | "dnf" | "dnf5")
            {
                bail!(
                    "Forbidden package manager `{program}` invoked on Bluefin Dakota (bootc/composefs)!"
                );
            }

            if !program.starts_with('/') && !st.available_cmds.contains(program) {
                return Ok(CmdOutput {
                    success: false,
                    code: 127,
                    stdout: String::new(),
                    stderr: format!("{program}: command not found"),
                });
            }
        }

        match program {
            "systemctl" => self.handle_systemctl(args),
            "rpm-ostree" => self.handle_rpm_ostree(args),
            "bootc" => self.handle_bootc(args),
            "dnf" | "dnf5" | "apt-get" | "pacman" => {
                let mut st = self.state.lock().unwrap();
                for &a in args {
                    if !a.starts_with('-') && !matches!(a, "install" | "update" | "-S") {
                        st.installed_packages.insert(a.into());
                    }
                }
                if args.contains(&"chrony") {
                    let u = if self.distro == DistroKind::Ubuntu {
                        "chrony.service"
                    } else {
                        "chronyd.service"
                    };
                    st.active_sys_units.insert(u.into());
                }
                self.ok_out("packages installed\n")
            }
            "podman" => {
                if args.first().copied() == Some("ps") {
                    let st = self.state.lock().unwrap();
                    if st.active_sys_units.contains("blocky.service") {
                        return self.ok_out("blocky\n");
                    }
                    return self.ok_out("");
                }
                self.ok_out("podman ok\n")
            }
            "firewall-cmd" => self.handle_firewall_cmd(args),
            "ufw" => self.handle_ufw(args),
            "nft" => self.handle_nft(args),
            "resolvectl" => self.handle_resolvectl(args),
            "dig" => self.handle_dig(args),
            "wg" => self.handle_wg(args),
            "ip" => self.handle_ip(args),
            "chronyc" => self.handle_chronyc(args),
            "sysctl" => self.handle_sysctl(args),
            "flatpak" => self.handle_flatpak(args),
            "pgrep" => self.handle_pgrep(args),
            "grubby" => {
                let mut st = self.state.lock().unwrap();
                for &a in args {
                    if let Some(vals) = a.strip_prefix("--args=") {
                        for k in vals.split_whitespace() {
                            if !st.staged_kargs.contains(&k.to_string()) {
                                st.staged_kargs.push(k.to_string());
                            }
                        }
                        st.pending_reboot = true;
                    }
                }
                self.ok_out("")
            }
            "update-grub" | "sdboot-manage" => {
                let mut st = self.state.lock().unwrap();
                st.pending_reboot = true;
                self.ok_out("updated\n")
            }
            "mokutil" => self.ok_out("SecureBoot enabled\n"),
            "getenforce" => self.ok_out("Enforcing\n"),
            "aa-status" => {
                self.ok_out("apparmor module is loaded.\n42 profiles are in enforce mode.\n")
            }
            "lsmod" => {
                let st = self.state.lock().unwrap();
                if st.has_nvidia_gpu {
                    self.ok_out("Module Size Used by\nnvidia 60000000 1\n")
                } else {
                    self.ok_out("Module Size Used by\namdgpu 12000000 1\n")
                }
            }
            "modinfo" => {
                if args.contains(&"version") {
                    self.ok_out("620.73.04\n")
                } else if args.contains(&"nvidia") {
                    self.ok_out("Aegis MOK Secure Boot Signer\n")
                } else {
                    self.ok_out("Fedora Kernel\n")
                }
            }
            "hostname" => self.ok_out("aegis-sim\n"),
            "loginctl" | "id" | "findmnt" | "fwupdmgr" => self.ok_out("ok\n"),
            "/etc/wireguard/warp-bypass.sh" => {
                let up = args.first().copied() != Some("down");
                self.state.lock().unwrap().warp_bypass_up = up;
                self.ok_out("bypass updated\n")
            }
            other => bail!("Unhandled simulated command `{other}` args={args:?}"),
        }
    }

    fn handle_systemctl(&self, args: &[&str]) -> Result<CmdOutput> {
        let user_mode = args.contains(&"--user");
        let positional: Vec<&str> = args
            .iter()
            .copied()
            .filter(|a| !a.starts_with('-'))
            .collect();
        let action = positional.first().copied().unwrap_or("");
        let target = positional.get(1).copied().unwrap_or("");

        match action {
            "daemon-reload" => self.ok_out(""),
            "enable" | "start" | "restart" | "reload-or-restart" => {
                let unit = if target.ends_with(".service")
                    || target.ends_with(".timer")
                    || target.ends_with(".slice")
                {
                    target.to_string()
                } else {
                    format!("{target}.service")
                };

                // Validate blocky quadlet SELinux rule on restart/start
                if unit == "blocky.service" {
                    if !self.path_exists(Path::new("/etc/blocky/config.yml"))
                        || !self.path_exists(Path::new("/etc/containers/systemd/blocky.container"))
                    {
                        return self.fail_out(1, "blocky configs missing");
                    }
                    if matches!(
                        self.distro,
                        DistroKind::FedoraKinoite | DistroKind::FedoraWorkstation
                    ) {
                        let quadlet = self
                            .read_file(Path::new("/etc/containers/systemd/blocky.container"))
                            .unwrap_or_default();
                        if !quadlet.contains(":ro,Z") {
                            return self.fail_out(
                                1,
                                "SELinux permission denied: blocky.container missing :Z label",
                            );
                        }
                    }
                }

                let mut st = self.state.lock().unwrap();
                if user_mode {
                    if action == "enable" {
                        st.enabled_user_units.insert(unit.clone());
                    }
                    if action != "enable" || args.contains(&"--now") {
                        st.active_user_units.insert(unit);
                    }
                } else {
                    if action == "enable" {
                        st.enabled_sys_units.insert(unit.clone());
                    }
                    if action != "enable" || args.contains(&"--now") {
                        st.active_sys_units.insert(unit.clone());
                        if unit == "wg-quick@warp.service" {
                            let _ = self.write_file(
                                Path::new("/sys/class/net/warp/operstate"),
                                "unknown\n",
                                0o644,
                            );
                        }
                    }
                }
                self.ok_out("")
            }
            "stop" | "disable" => {
                let unit = if target.ends_with(".service")
                    || target.ends_with(".timer")
                    || target.ends_with(".slice")
                {
                    target.to_string()
                } else {
                    format!("{target}.service")
                };
                let mut st = self.state.lock().unwrap();
                if user_mode {
                    if action == "disable" {
                        st.enabled_user_units.remove(&unit);
                    }
                    if action == "stop" || args.contains(&"--now") {
                        st.active_user_units.remove(&unit);
                    }
                } else {
                    if action == "disable" {
                        st.enabled_sys_units.remove(&unit);
                    }
                    if action == "stop" || args.contains(&"--now") {
                        st.active_sys_units.remove(&unit);
                        if unit == "wg-quick@warp.service" {
                            let _ = self.remove_path(Path::new("/sys/class/net/warp"));
                        }
                    }
                }
                self.ok_out("")
            }
            "is-active" => {
                let active = self.service_is_active(target, user_mode);
                if active {
                    self.ok_out("active\n")
                } else {
                    self.fail_out(3, "inactive\n")
                }
            }
            "is-enabled" => {
                let st = self.state.lock().unwrap();
                let unit = if target.contains('.') {
                    target.to_string()
                } else {
                    format!("{target}.service")
                };
                let enabled = if user_mode {
                    st.enabled_user_units.contains(&unit)
                } else {
                    st.enabled_sys_units.contains(&unit)
                };
                if enabled {
                    self.ok_out("enabled\n")
                } else {
                    self.fail_out(1, "disabled\n")
                }
            }
            "list-timers" => {
                let st = self.state.lock().unwrap();
                let mut lines = Vec::new();
                for u in st
                    .active_sys_units
                    .iter()
                    .chain(st.active_user_units.iter())
                {
                    if u.ends_with(".timer") {
                        lines.push(format!("active {u}"));
                    }
                }
                self.ok_out(lines.join("\n"))
            }
            _ => self.ok_out(""),
        }
    }

    fn handle_rpm_ostree(&self, args: &[&str]) -> Result<CmdOutput> {
        let mut st = self.state.lock().unwrap();
        let sub = args.first().copied().unwrap_or("");
        match sub {
            "install" => {
                for &a in &args[1..] {
                    if !a.starts_with('-') {
                        st.layered_ostree_packages.insert(a.into());
                    }
                }
                st.pending_reboot = true;
                self.ok_out("Staging deployment done\n")
            }
            "kargs" => {
                let mut show = true;
                for &a in &args[1..] {
                    if let Some(k) = a.strip_prefix("--append-if-missing=") {
                        show = false;
                        if !st.staged_kargs.contains(&k.to_string()) {
                            st.staged_kargs.push(k.to_string());
                        }
                        st.pending_reboot = true;
                    } else if let Some(k) = a.strip_prefix("--delete-if-present=") {
                        show = false;
                        st.staged_kargs.retain(|x| x != k);
                        st.booted_kargs.retain(|x| x != k);
                    }
                }
                if show {
                    let all: Vec<String> = st
                        .booted_kargs
                        .iter()
                        .chain(st.staged_kargs.iter())
                        .cloned()
                        .collect();
                    return self.ok_out(format!("{}\n", all.join(" ")));
                }
                self.ok_out("kargs updated\n")
            }
            "status" => {
                if args.contains(&"--json") {
                    let pkg_list: Vec<String> =
                        st.layered_ostree_packages.iter().cloned().collect();
                    let json = serde_json::json!({
                        "deployments": [
                            {
                                "booted": true,
                                "staged": false,
                                "requested-packages": pkg_list,
                                "version": "45.20261209.0"
                            }
                        ]
                    });
                    self.ok_out(json.to_string())
                } else {
                    self.ok_out("State: idle\nDeployments:\n* fedora:fedora/45/x86_64/kinoite\n")
                }
            }
            _ => self.ok_out(""),
        }
    }

    fn handle_bootc(&self, args: &[&str]) -> Result<CmdOutput> {
        if args.first().copied() == Some("status") && args.contains(&"--json") {
            let staged_exists = self.path_exists(Path::new("/etc/aegis/bootc/Containerfile.aegis"));
            let json = serde_json::json!({
                "apiVersion": "org.containers.bootc/v1alpha1",
                "kind": "BootcHost",
                "status": {
                    "booted": {
                        "image": {
                            "image": {
                                "image": "ghcr.io/ublue-os/bluefin:dakota"
                            }
                        }
                    },
                    "staged": if staged_exists { Some(serde_json::json!({"image": {"image": {"image": "localhost/bluefin-aegis:latest"}}})) } else { None::<serde_json::Value> }
                }
            });
            return self.ok_out(json.to_string());
        }
        self.ok_out("bootc idle\n")
    }

    fn handle_firewall_cmd(&self, args: &[&str]) -> Result<CmdOutput> {
        let mut st = self.state.lock().unwrap();
        let permanent = args.contains(&"--permanent");
        let mut zone = if permanent {
            st.firewalld.default_zone_perm.clone()
        } else {
            st.firewalld.default_zone_run.clone()
        };

        for &a in args {
            if let Some(z) = a.strip_prefix("--zone=") {
                zone = z.to_string();
            }
        }

        if args.contains(&"--reload") {
            st.firewalld.default_zone_run = st.firewalld.default_zone_perm.clone();
            st.firewalld.sources_run = st.firewalld.sources_perm.clone();
            st.firewalld.ifaces_run = st.firewalld.ifaces_perm.clone();
            st.firewalld.ports_run = st.firewalld.ports_perm.clone();
            st.firewalld.rich_run = st.firewalld.rich_perm.clone();
            return self.ok_out("success\n");
        }

        if args.contains(&"--get-default-zone") {
            return self.ok_out(format!("{}\n", st.firewalld.default_zone_run));
        }

        if args.contains(&"--get-active-zones") {
            let mut zones: BTreeSet<String> = BTreeSet::new();
            zones.extend(st.firewalld.ifaces_run.keys().cloned());
            zones.extend(st.firewalld.sources_run.keys().cloned());
            let mut out = String::new();
            for z in zones {
                let ifaces = st.firewalld.ifaces_run.get(&z).filter(|s| !s.is_empty());
                let sources = st.firewalld.sources_run.get(&z).filter(|s| !s.is_empty());
                if ifaces.is_none() && sources.is_none() {
                    continue;
                }
                out.push_str(&format!("{z}\n"));
                if let Some(ifs) = ifaces {
                    let joined = ifs.iter().cloned().collect::<Vec<_>>().join(" ");
                    out.push_str(&format!("  interfaces: {joined}\n"));
                }
                if let Some(srcs) = sources {
                    let joined = srcs.iter().cloned().collect::<Vec<_>>().join(" ");
                    out.push_str(&format!("  sources: {joined}\n"));
                }
            }
            return self.ok_out(out);
        }

        if let Some(idx) = args.iter().position(|&a| a == "--set-default-zone")
            && let Some(&z) = args.get(idx + 1)
        {
            st.firewalld.default_zone_perm = z.to_string();
            st.firewalld.default_zone_run = z.to_string();
            return self.ok_out("success\n");
        }
        for &a in args {
            if let Some(z) = a.strip_prefix("--set-default-zone=") {
                st.firewalld.default_zone_perm = z.to_string();
                st.firewalld.default_zone_run = z.to_string();
                return self.ok_out("success\n");
            }
        }

        if args.contains(&"--list-sources") {
            let map = if permanent {
                &st.firewalld.sources_perm
            } else {
                &st.firewalld.sources_run
            };
            let list: Vec<String> = map
                .get(&zone)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            return self.ok_out(format!("{}\n", list.join(" ")));
        }

        if args.contains(&"--list-all") {
            let (sources, ifaces, ports, rich) = if permanent {
                (
                    st.firewalld.sources_perm.get(&zone),
                    st.firewalld.ifaces_perm.get(&zone),
                    st.firewalld.ports_perm.get(&zone),
                    st.firewalld.rich_perm.get(&zone),
                )
            } else {
                (
                    st.firewalld.sources_run.get(&zone),
                    st.firewalld.ifaces_run.get(&zone),
                    st.firewalld.ports_run.get(&zone),
                    st.firewalld.rich_run.get(&zone),
                )
            };
            let s_str = sources
                .map(|x| x.iter().cloned().collect::<Vec<_>>().join(" "))
                .unwrap_or_default();
            let i_str = ifaces
                .map(|x| x.iter().cloned().collect::<Vec<_>>().join(" "))
                .unwrap_or_default();
            let p_str = ports
                .map(|x| x.iter().cloned().collect::<Vec<_>>().join(" "))
                .unwrap_or_default();
            let r_str = rich
                .map(|x| {
                    x.iter()
                        .map(|r| format!("  {r}"))
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default();
            return self.ok_out(format!(
                "{zone}\n  target: DROP\n  interfaces: {i_str}\n  sources: {s_str}\n  ports: {p_str}\n  rich rules:\n{r_str}\n"
            ));
        }

        for &a in args {
            if let Some(src) = a.strip_prefix("--add-source=") {
                if permanent {
                    st.firewalld
                        .sources_perm
                        .entry(zone.clone())
                        .or_default()
                        .insert(src.into());
                } else {
                    st.firewalld
                        .sources_run
                        .entry(zone.clone())
                        .or_default()
                        .insert(src.into());
                }
            } else if let Some(src) = a.strip_prefix("--remove-source=") {
                if permanent {
                    if let Some(set) = st.firewalld.sources_perm.get_mut(&zone) {
                        set.remove(src);
                    }
                } else if let Some(set) = st.firewalld.sources_run.get_mut(&zone) {
                    set.remove(src);
                }
            } else if let Some(iface) = a.strip_prefix("--change-interface=") {
                if permanent {
                    for s in st.firewalld.ifaces_perm.values_mut() {
                        s.remove(iface);
                    }
                    st.firewalld
                        .ifaces_perm
                        .entry(zone.clone())
                        .or_default()
                        .insert(iface.into());
                } else {
                    for s in st.firewalld.ifaces_run.values_mut() {
                        s.remove(iface);
                    }
                    st.firewalld
                        .ifaces_run
                        .entry(zone.clone())
                        .or_default()
                        .insert(iface.into());
                }
            } else if let Some(port) = a.strip_prefix("--add-port=") {
                if permanent {
                    st.firewalld
                        .ports_perm
                        .entry(zone.clone())
                        .or_default()
                        .insert(port.into());
                } else {
                    st.firewalld
                        .ports_run
                        .entry(zone.clone())
                        .or_default()
                        .insert(port.into());
                }
            } else if let Some(rule) = a.strip_prefix("--add-rich-rule=") {
                if permanent {
                    st.firewalld
                        .rich_perm
                        .entry(zone.clone())
                        .or_default()
                        .insert(rule.into());
                } else {
                    st.firewalld
                        .rich_run
                        .entry(zone.clone())
                        .or_default()
                        .insert(rule.into());
                }
            }
        }

        self.ok_out("success\n")
    }

    fn handle_ufw(&self, args: &[&str]) -> Result<CmdOutput> {
        let mut st = self.state.lock().unwrap();
        if args.first().copied() == Some("status") {
            if !st.ufw_enabled {
                return self.ok_out("Status: inactive\n");
            }
            let rules = st.ufw_rules.join("\n");
            return self.ok_out(format!(
                "Status: active\nLogging: on (low)\nDefault: {} (incoming), {} (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n{rules}\n",
                st.ufw_default_in, st.ufw_default_out
            ));
        }

        if args.contains(&"enable") {
            st.ufw_enabled = true;
            st.active_sys_units.insert("ufw.service".into());
            return self.ok_out("Firewall is active and enabled on system startup\n");
        }
        if args.len() >= 3 && args[0] == "default" {
            match args[2] {
                "incoming" => st.ufw_default_in = args[1].into(),
                "outgoing" => st.ufw_default_out = args[1].into(),
                _ => {}
            }
        } else if args.first().copied() == Some("allow") {
            st.ufw_rules.push(format!("ALLOW {}", args[1..].join(" ")));
        }
        self.ok_out("Rules updated\n")
    }

    fn handle_nft(&self, args: &[&str]) -> Result<CmdOutput> {
        let mut st = self.state.lock().unwrap();
        if args.first().copied() == Some("-f")
            && let Some(p) = args.get(1)
        {
            if self.path_exists(Path::new(p)) {
                st.nft_ruleset_loaded = true;
                return self.ok_out("");
            }
            return self.fail_out(1, "missing nft file");
        }
        if args.starts_with(&["list", "ruleset"]) {
            if (st.nft_ruleset_loaded || st.active_sys_units.contains("nftables.service"))
                && let Ok(conf) = self.read_file(Path::new("/etc/nftables.d/aegis-inbound.nft"))
            {
                return self.ok_out(conf);
            }
            return self.ok_out("");
        }
        self.ok_out("")
    }

    fn handle_resolvectl(&self, args: &[&str]) -> Result<CmdOutput> {
        let mut st = self.state.lock().unwrap();
        match args.first().copied() {
            Some("revert") => {
                if let Some(&iface) = args.get(1) {
                    st.reverted_ifaces.insert(iface.into());
                }
                self.ok_out("")
            }
            Some("dns") => {
                if self.has_dns_leak(&st) {
                    self.ok_out("Global:\nLink 2 (enp7s0): 192.168.1.1\n")
                } else {
                    self.ok_out("Global: 127.0.0.1:5354\nLink 2 (enp7s0):\n")
                }
            }
            _ => {
                if self.has_dns_leak(&st) {
                    self.ok_out(
                        "Global\n  Protocols: +LLMNR +mDNS\nLink 2 (enp7s0)\n  Current Scopes: DNS\n  Current DNS Server: 192.168.1.1\n  DNS Servers: 192.168.1.1\n",
                    )
                } else {
                    self.ok_out(
                        "Global\n  Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\n  resolv.conf mode: stub\n  Current DNS Server: 127.0.0.1:5354\n  DNS Servers: 127.0.0.1:5354\nLink 2 (enp7s0)\n  Current Scopes: none\n",
                    )
                }
            }
        }
    }

    fn handle_dig(&self, args: &[&str]) -> Result<CmdOutput> {
        let st = self.state.lock().unwrap();
        if !self.is_blocky_reachable(&st) {
            return self.fail_out(9, ";; connection timed out; no servers could be reached\n");
        }
        let joined = args.join(" ");
        if joined.contains("doubleclick.net") || joined.contains("ads.") {
            self.ok_out("0.0.0.0\n")
        } else if args.contains(&"+short") {
            self.ok_out("9.9.9.9\n")
        } else {
            self.ok_out(";; QUESTION SECTION:\n;quad9.net. IN A\n;; ANSWER SECTION:\nquad9.net. 300 IN A 9.9.9.9\n")
        }
    }

    fn handle_wg(&self, args: &[&str]) -> Result<CmdOutput> {
        let st = self.state.lock().unwrap();
        let active = st.active_sys_units.contains("wg-quick@warp.service");
        if !active {
            return self.fail_out(1, "Unable to access interface: No such device\n");
        }
        if !self.is_warp_allowed_by_opensnitch(&st) {
            return self.fail_out(
                1,
                "warp handshake stalled: blocked by opensnitch outbound deny without 162.159.192.1:2408 exclusion\n",
            );
        }
        if args.contains(&"dump") {
            self.ok_out("pk\tpub\t51820\toff\npeer\t(none)\t162.159.192.1:2408\t0.0.0.0/0,::/0\t1700000000\t1024\t2048\t25\n")
        } else {
            self.ok_out(
                "interface: warp\n  public key: AegisTestPubKey=\n  listening port: 51820\n\npeer: CloudflareWARPPeer=\n  endpoint: 162.159.192.1:2408\n  allowed ips: 0.0.0.0/0, ::/0\n  latest handshake: 3 seconds ago\n  transfer: 4.20 MiB received, 1.80 MiB sent\n",
            )
        }
    }

    fn handle_ip(&self, args: &[&str]) -> Result<CmdOutput> {
        let st = self.state.lock().unwrap();
        if args.first().copied() == Some("rule") {
            if st.warp_bypass_up {
                return self.ok_out(
                    "0:\tfrom all lookup local\n90:\tfrom all fwmark 0xca6c lookup main\n95:\tfrom all uidrange 1000-1000 lookup main\n32766:\tfrom all lookup main\n",
                );
            }
            return self.ok_out("0:\tfrom all lookup local\n32766:\tfrom all lookup main\n");
        }
        if args.join(" ").contains("warp") {
            if st.active_sys_units.contains("wg-quick@warp.service")
                && self.is_warp_allowed_by_opensnitch(&st)
            {
                return self
                    .ok_out("9: warp: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1280 state UNKNOWN\n");
            }
            return self.fail_out(1, "Device \"warp\" does not exist.\n");
        }
        self.ok_out("2: enp7s0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n")
    }

    fn handle_chronyc(&self, args: &[&str]) -> Result<CmdOutput> {
        let st = self.state.lock().unwrap();
        let unit = if self.distro == DistroKind::Ubuntu {
            "chrony.service"
        } else {
            "chronyd.service"
        };
        if !st.active_sys_units.contains(unit) {
            return self.fail_out(1, "506 Cannot talk to daemon\n");
        }
        let conf_path = if self.distro == DistroKind::Ubuntu {
            "/etc/chrony/chrony.conf"
        } else {
            "/etc/chrony.conf"
        };
        let has_nts = self
            .read_file(Path::new(conf_path))
            .map(|c| c.contains("nts"))
            .unwrap_or(false);
        if args.contains(&"authdata") {
            if has_nts {
                self.ok_out(
                    "Name/IP address             Mode KeyID Type KLen Last Atmp  NAK Cook CLen\n=========================================================================\ntime.cloudflare.com          NTS     1   15  256  30m    0    0    8  100\nnts.netnod.se                NTS     1   15  256  30m    0    0    8  100\n",
                )
            } else {
                self.ok_out("")
            }
        } else if args.contains(&"sources") {
            self.ok_out("^* time.cloudflare.com 3 6 377 12 +123us[ +150us] +/- 8ms\n")
        } else {
            self.ok_out("Reference ID : A9FE0001 (time.cloudflare.com)\nStratum : 4\n")
        }
    }

    fn handle_sysctl(&self, args: &[&str]) -> Result<CmdOutput> {
        if args.contains(&"--system") {
            self.apply_sysctl_files();
            return self.ok_out("* Applying /etc/sysctl.d/99-hardening.conf ...\n");
        }
        let key = args
            .iter()
            .rfind(|a| !a.starts_with('-'))
            .copied()
            .unwrap_or("");
        if let Some(v) = self.read_sysctl(key) {
            if args.contains(&"-n") {
                self.ok_out(format!("{v}\n"))
            } else {
                self.ok_out(format!("{key} = {v}\n"))
            }
        } else {
            self.fail_out(255, format!("sysctl: cannot stat /proc/sys/{key}"))
        }
    }

    fn handle_flatpak(&self, args: &[&str]) -> Result<CmdOutput> {
        let mut st = self.state.lock().unwrap();
        match args.first().copied() {
            Some("list") => {
                if args.contains(&"--runtime") {
                    let out: Vec<String> = st.flatpak_runtimes.iter().cloned().collect();
                    return self.ok_out(format!("{}\n", out.join("\n")));
                }
                let out: Vec<String> = st.flatpak_apps.iter().cloned().collect();
                self.ok_out(format!("{}\n", out.join("\n")))
            }
            Some("override") => {
                if args.contains(&"--show") {
                    let app_id = args.last().copied().unwrap_or("");
                    if let Some(flags) = st.flatpak_overrides.get(app_id) {
                        let mut sockets = Vec::new();
                        let mut devices = Vec::new();
                        let mut filesystems = Vec::new();
                        for f in flags {
                            if let Some(v) = f.strip_prefix("--nosocket=") {
                                sockets.push(format!("!{v}"));
                            } else if let Some(v) = f.strip_prefix("--socket=") {
                                sockets.push(v.into());
                            } else if let Some(v) = f.strip_prefix("--nodevice=") {
                                devices.push(format!("!{v}"));
                            } else if let Some(v) = f.strip_prefix("--device=") {
                                devices.push(v.into());
                            } else if let Some(v) = f.strip_prefix("--nofilesystem=") {
                                filesystems.push(format!("!{v}"));
                            } else if let Some(v) = f.strip_prefix("--filesystem=") {
                                filesystems.push(v.into());
                            }
                        }
                        let mut ini = String::from("[Context]\n");
                        if !sockets.is_empty() {
                            ini.push_str(&format!("sockets={};\n", sockets.join(";")));
                        }
                        if !devices.is_empty() {
                            ini.push_str(&format!("devices={};\n", devices.join(";")));
                        }
                        if !filesystems.is_empty() {
                            ini.push_str(&format!("filesystems={};\n", filesystems.join(";")));
                        }
                        return self.ok_out(ini);
                    }
                    return self.ok_out("");
                }

                let app_id = args
                    .iter()
                    .rev()
                    .find(|a| !a.starts_with('-'))
                    .copied()
                    .unwrap_or("")
                    .to_string();
                let flags: Vec<String> = args
                    .iter()
                    .filter(|a| a.starts_with("--") && *a != &"--user")
                    .map(|a| (*a).to_string())
                    .collect();
                st.flatpak_overrides.insert(app_id, flags);
                self.ok_out("")
            }
            _ => self.ok_out(""),
        }
    }

    fn handle_pgrep(&self, args: &[&str]) -> Result<CmdOutput> {
        let st = self.state.lock().unwrap();
        let needle = args.last().copied().unwrap_or("");
        let alive = match needle {
            s if s.contains("opensnitch-ui") || s.contains("opensnitch") => {
                st.active_sys_units.contains("opensnitch.service")
            }
            s if s.contains("vault-autolockd") => {
                st.active_user_units.contains("vault-autolockd.service")
            }
            s if s.contains("blocky") => st.active_sys_units.contains("blocky.service"),
            _ => false,
        };
        if alive {
            self.ok_out("4242\n")
        } else {
            self.fail_out(1, "")
        }
    }
}

impl SystemEnv for SimLinuxEnv {
    fn root(&self) -> &Path {
        &self.root_dir
    }

    fn home_dir(&self) -> PathBuf {
        self.home.clone()
    }

    fn uid(&self) -> u32 {
        self.uid
    }

    fn env_var(&self, key: &str) -> Option<String> {
        match key {
            "HOME" => Some(self.home.display().to_string()),
            "USER" => Some(self.user.clone()),
            "XDG_SESSION_TYPE" => Some("wayland".into()),
            "AEGIS_ROOT" => Some(self.root_dir.display().to_string()),
            _ => None,
        }
    }

    fn command_exists(&self, program: &str) -> bool {
        self.state.lock().unwrap().available_cmds.contains(program)
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput> {
        self.handle_cmd(program, args)
            .with_context(|| format!("SimLinuxEnv::run_cmd({program}, {args:?})"))
    }

    fn run_privileged(
        &self,
        program: &str,
        args: &[&str],
        _prefer_pkexec: bool,
    ) -> Result<CmdOutput> {
        self.handle_cmd(program, args)
            .with_context(|| format!("SimLinuxEnv::run_privileged({program}, {args:?})"))
    }

    fn service_is_active(&self, unit: &str, user: bool) -> bool {
        let st = self.state.lock().unwrap();
        let normalized = if unit.contains('.') {
            unit.to_string()
        } else {
            format!("{unit}.service")
        };
        if user {
            st.active_user_units.contains(&normalized)
        } else {
            st.active_sys_units.contains(&normalized)
        }
    }

    fn http_request(&self, addr: &str, _method: &str, path: &str) -> Result<(u16, String)> {
        let st = self.state.lock().unwrap();
        if addr == "127.0.0.1:4000" && path == "/api/blocking/status" {
            if st.active_sys_units.contains("blocky.service") {
                return Ok((
                    200,
                    r#"{"enabled":true,"disabledGroups":[],"autoEnableInSec":0}"#.into(),
                ));
            }
            bail!("Connection refused: blocky.service inactive");
        }
        bail!("Unhandled http_request {addr}{path}")
    }
}

fn default_test_config() -> AegisConfig {
    AegisConfig {
        blocky_api_addr: "127.0.0.1:4000".into(),
        blocky_dns_server: "127.0.0.1:5354".into(),
        warp_interface: "warp".into(),
        warp_endpoint_ip: "162.159.192.1".into(),
        warp_endpoint_port: 2408,
        bypass_slice: "vpnbypass.slice".into(),
        expected_firewall_zone: "drop".into(),
        expected_trusted_sources: vec!["10.88.0.0/16".into()],
        expected_opensnitch_default: "deny".into(),
        hardened_browser_flatpaks: vec![
            "org.mozilla.firefox".into(),
            "org.chromium.Chromium".into(),
        ],
        hardened_app_flatpaks: vec!["org.qbittorrent.qBittorrent".into()],
        expected_kargs: vec!["init_on_alloc=1".into(), "slab_nomerge".into()],
        ..Default::default()
    }
}

fn test_opts() -> ProvisionOptions {
    ProvisionOptions {
        dry_run: false,
        container_mode: false,
        skip_packages: false,
        target_user: "alberto".into(),
    }
}

fn describe_non_ok(snap: &SystemSnapshot) -> String {
    let mut lines = Vec::new();
    for s in &snap.shields {
        for c in &s.checks {
            if !matches!(c.status, Severity::Ok | Severity::NotApplicable) {
                lines.push(format!(
                    "[{}/{:?}] {}: {} — {:?}",
                    s.id, c.status, c.id, c.title, c.detail
                ));
            }
        }
    }
    lines.join("\n")
}

fn assert_all_ok(snap: &SystemSnapshot, log: &[String], context: &str) {
    let failures = describe_non_ok(snap);
    assert!(
        failures.is_empty(),
        "{context}: expected all checks Ok/NotApplicable, got score {:?}:\n{failures}\n--- command log tail ---\n{}",
        snap.overall_score,
        log.iter()
            .rev()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert_eq!(
        snap.overall_score,
        Some(100),
        "{context}: expected 100/100 score, got {:?}",
        snap.overall_score
    );
}

#[test]
fn bootstrap_fedora_kinoite_from_zero_to_100() {
    let sim = SimLinuxEnv::new(DistroKind::FedoraKinoite);
    let cfg = default_test_config();
    let opts = test_opts();

    let pre = AegisEngine::new(cfg.clone()).inspect_with_env(&sim);
    assert_eq!(pre.platform.distro_kind, DistroKind::FedoraKinoite);
    assert_eq!(pre.platform.inbound_firewall, InboundFirewall::Firewalld);
    assert_eq!(pre.platform.mac_system, MacSystem::Selinux);
    assert!(pre.platform.is_ostree);
    assert!(!pre.platform.is_bootc);
    assert!(
        pre.overall_score.is_some_and(|score| score < 60),
        "fresh unhardened Kinoite should score <60, got {:?}",
        pre.overall_score
    );

    let report = AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("Kinoite bootstrap");
    assert_eq!(report.distro, DistroKind::FedoraKinoite);
    assert_eq!(report.steps_executed.len(), 9);

    // Assert production-exact generated files
    let quadlet = sim
        .read_file(Path::new("/etc/containers/systemd/blocky.container"))
        .expect("blocky.container");
    assert!(
        quadlet.contains(":ro,Z"),
        "SELinux Fedora needs :ro,Z in blocky.container"
    );

    let blocky_yml = sim
        .read_file(Path::new("/etc/blocky/config.yml"))
        .expect("config.yml");
    assert!(blocky_yml.contains("connectIPVersion: v4"));
    assert!(blocky_yml.contains("wildcard/pro.plus-onlydomains.txt"));
    assert!(blocky_yml.contains("wildcard/tif-onlydomains.txt"));

    let nm_dns = sim
        .read_file(Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf"))
        .expect("10-blocky-dns.conf");
    assert!(nm_dns.contains("dns=none"));
    assert!(nm_dns.contains("systemd-resolved=false"));

    let sys_fw = sim
        .read_file(Path::new("/etc/opensnitchd/system-fw.json"))
        .expect("system-fw.json");
    assert!(check_opensnitch_warp_exclusion(
        &sys_fw,
        "162.159.192.1",
        "2408"
    ));

    let juego = sim
        .read_file(&sim.home_dir().join(".local/bin/juego-aislado"))
        .expect("juego-aislado");
    assert!(juego.contains("bwrap"));
    assert!(juego.contains("WAYLAND_DISPLAY") || juego.contains("wayland"));

    sim.simulate_reboot();

    let post = AegisEngine::new(cfg.clone()).inspect_with_env(&sim);
    assert_all_ok(&post, &sim.command_log(), "Fedora Kinoite post-reboot");

    // Second run: file-managed steps must report changed == false (idempotency)
    let second = AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("Kinoite second run");
    for id in [
        "blocky",
        "chrony-nts",
        "warp",
        "opensnitch",
        "isolation-vaults",
    ] {
        let step = second
            .steps_executed
            .iter()
            .find(|s| s.id == id)
            .unwrap_or_else(|| panic!("missing step {id}"));
        assert!(
            !step.changed,
            "second bootstrap run step `{id}` should have changed=false"
        );
    }

    // Rollback cleans generated files and restores pre-NTS chrony backup
    let rb = AegisProvisioner::rollback(&cfg, &sim, &opts).expect("rollback");
    assert!(rb.steps_executed[0].changed);
    assert!(!sim.path_exists(Path::new("/etc/blocky/config.yml")));
    assert!(!sim.path_exists(Path::new("/etc/opensnitchd/system-fw.json")));
    let chrony_restored = sim
        .read_file(Path::new("/etc/chrony.conf"))
        .expect("restored chrony.conf");
    assert!(chrony_restored.contains("fedora.pool.ntp.org"));
}

#[test]
fn bootstrap_fedora_workstation_from_zero_to_100() {
    let sim = SimLinuxEnv::new(DistroKind::FedoraWorkstation);
    let cfg = default_test_config();
    let opts = test_opts();

    let pre = AegisEngine::new(cfg.clone()).inspect_with_env(&sim);
    assert_eq!(pre.platform.distro_kind, DistroKind::FedoraWorkstation);
    assert_eq!(pre.platform.inbound_firewall, InboundFirewall::Firewalld);
    assert_eq!(pre.platform.mac_system, MacSystem::Selinux);
    assert!(!pre.platform.is_ostree);

    AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("Fedora Workstation bootstrap");
    assert!(
        sim.command_log()
            .iter()
            .any(|c| c.starts_with("dnf5 install") || c.starts_with("dnf install"))
    );
    let quadlet = sim
        .read_file(Path::new("/etc/containers/systemd/blocky.container"))
        .expect("blocky.container");
    assert!(quadlet.contains(":ro,Z"));

    sim.simulate_reboot();
    let post = AegisEngine::new(cfg).inspect_with_env(&sim);
    assert_all_ok(&post, &sim.command_log(), "Fedora Workstation post-reboot");
}

#[test]
fn bootstrap_ubuntu_from_zero_to_100() {
    let sim = SimLinuxEnv::new(DistroKind::Ubuntu);
    let cfg = default_test_config();
    let opts = test_opts();

    let pre = AegisEngine::new(cfg.clone()).inspect_with_env(&sim);
    assert_eq!(pre.platform.distro_kind, DistroKind::Ubuntu);
    assert_eq!(pre.platform.inbound_firewall, InboundFirewall::Ufw);
    assert_eq!(pre.platform.mac_system, MacSystem::AppArmor);

    AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("Ubuntu bootstrap");

    let quadlet = sim
        .read_file(Path::new("/etc/containers/systemd/blocky.container"))
        .expect("blocky.container");
    assert!(
        !quadlet.contains(":ro,Z"),
        "Ubuntu AppArmor must NOT emit SELinux :ro,Z label"
    );
    assert!(quadlet.contains(":ro\n") || quadlet.contains(":ro "));

    let chrony = sim
        .read_file(Path::new("/etc/chrony/chrony.conf"))
        .expect("/etc/chrony/chrony.conf");
    assert!(chrony.contains("nts"));
    assert!(sim.path_exists(Path::new("/etc/apt/apt.conf.d/20auto-upgrades")));
    assert!(sim.path_exists(Path::new("/etc/default/grub.d/99-aegis-hardening.cfg")));

    sim.simulate_reboot();
    let post = AegisEngine::new(cfg).inspect_with_env(&sim);
    assert_all_ok(&post, &sim.command_log(), "Ubuntu post-reboot");
}

#[test]
fn bootstrap_cachyos_from_zero_to_100() {
    let sim = SimLinuxEnv::new(DistroKind::CachyOs);
    let cfg = default_test_config();
    let opts = test_opts();

    let pre = AegisEngine::new(cfg.clone()).inspect_with_env(&sim);
    assert_eq!(pre.platform.distro_kind, DistroKind::CachyOs);
    assert_eq!(pre.platform.inbound_firewall, InboundFirewall::Ufw);

    AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("CachyOS bootstrap");
    assert!(sim.command_log().iter().any(|c| c.starts_with("pacman -S")));

    let sdboot = sim
        .read_file(Path::new("/etc/sdboot-manage.conf"))
        .expect("sdboot-manage.conf");
    assert!(sdboot.contains("init_on_alloc=1"));
    assert!(sdboot.contains("slab_nomerge"));

    sim.simulate_reboot();
    let post = AegisEngine::new(cfg).inspect_with_env(&sim);
    assert_all_ok(&post, &sim.command_log(), "CachyOS post-reboot");
}

#[test]
fn bootstrap_bluefin_dakota_from_zero_to_100() {
    let sim = SimLinuxEnv::new(DistroKind::Bluefin);
    let cfg = default_test_config();
    let opts = test_opts();

    let pre = AegisEngine::new(cfg.clone()).inspect_with_env(&sim);
    assert_eq!(pre.platform.distro_kind, DistroKind::Bluefin);
    assert!(pre.platform.is_bootc);
    assert!(!pre.platform.is_ostree);
    assert_eq!(pre.platform.inbound_firewall, InboundFirewall::Nftables);

    AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("Bluefin Dakota bootstrap");

    let log = sim.command_log();
    assert!(
        !log.iter()
            .any(|c| c.starts_with("rpm-ostree") || c.starts_with("dnf")),
        "Bluefin Dakota must NEVER invoke rpm-ostree or dnf; log: {log:?}"
    );
    assert!(sim.path_exists(Path::new("/etc/aegis/bootc/Containerfile.aegis")));
    assert!(sim.path_exists(Path::new("/etc/aegis/bootc/10-aegis-kargs.toml")));
    assert!(sim.path_exists(Path::new("/etc/kernel/cmdline.d/10-aegis-hardening.conf")));
    assert!(sim.path_exists(Path::new("/etc/nftables.d/aegis-inbound.nft")));

    // Bootc custom image rebuild + reboot brings opensnitchd, nftables, and kargs live
    sim.simulate_reboot();
    let post = AegisEngine::new(cfg).inspect_with_env(&sim);
    assert_eq!(post.overall_status, Severity::Unknown);
    assert_eq!(post.coverage.unknown, 1);
    assert_eq!(post.coverage.evaluated + 1, post.coverage.applicable());
    assert!(
        post.shields
            .iter()
            .flat_map(|s| &s.checks)
            .any(|c| c.id == "selinux" && c.status == Severity::Unknown)
    );

    // Repeat the same audit with SELinux reporting available.
    sim.state
        .lock()
        .unwrap()
        .available_cmds
        .insert("getenforce".into());
    let complete = AegisEngine::new(default_test_config()).inspect_with_env(&sim);
    assert_all_ok(&complete, &sim.command_log(), "Bluefin Dakota post-reboot");
    assert_eq!(complete.coverage.evaluated, complete.coverage.applicable());
}

#[test]
fn regression_opensnitch_deny_without_warp_exclusion_breaks_tunnel() {
    let sim = SimLinuxEnv::new(DistroKind::FedoraKinoite);
    let cfg = default_test_config();
    let opts = test_opts();

    AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("bootstrap");
    sim.simulate_reboot();

    // Remove the outer-UDP exclusion while DefaultAction remains "deny"
    sim.write_file(
        Path::new("/etc/opensnitchd/system-fw.json"),
        r#"{"Enabled":true,"Chains":[]}"#,
        0o644,
    )
    .unwrap();

    let wg_out = sim.run_cmd("wg", &["show", "warp"]).expect("wg command");
    assert!(
        !wg_out.success,
        "WARP WireGuard handshake MUST fail when OpenSnitch is in deny mode without 162.159.192.1:2408 exclusion"
    );

    let snap = AegisEngine::new(cfg).inspect_with_env(&sim);
    let fw_shield = snap.shields.iter().find(|s| s.id == "firewalls").unwrap();
    let excl_check = fw_shield
        .checks
        .iter()
        .find(|c| c.id == "opensnitch-warp-excl")
        .unwrap();
    assert_eq!(excl_check.status, Severity::Critical);
}

#[test]
fn regression_firewalld_reload_without_permanent_trusted_breaks_blocky() {
    let sim = SimLinuxEnv::new(DistroKind::FedoraKinoite);
    let cfg = default_test_config();
    let opts = test_opts();

    AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("bootstrap");
    sim.simulate_reboot();

    // Simulate non-permanent trusted source mistake: wipe permanent trusted source,
    // leave only runtime trusted source, then trigger firewall-cmd --reload.
    sim.run_privileged(
        "firewall-cmd",
        &[
            "--permanent",
            "--zone=trusted",
            "--remove-source=10.88.0.0/16",
        ],
        false,
    )
    .unwrap();
    sim.run_privileged(
        "firewall-cmd",
        &["--zone=trusted", "--add-source=10.88.0.0/16"],
        false,
    )
    .unwrap();

    let dig_before = sim
        .run_cmd("dig", &["+short", "@127.0.0.1", "-p", "5354", "quad9.net"])
        .unwrap();
    assert!(dig_before.success);

    sim.run_privileged("firewall-cmd", &["--reload"], false)
        .unwrap();

    let dig_after = sim
        .run_cmd("dig", &["+short", "@127.0.0.1", "-p", "5354", "quad9.net"])
        .unwrap();
    assert!(
        !dig_after.success,
        "Blocky DNS must break after firewall-cmd --reload if 10.88.0.0/16 was not added with --permanent"
    );

    let snap = AegisEngine::new(cfg).inspect_with_env(&sim);
    let fw_shield = snap.shields.iter().find(|s| s.id == "firewalls").unwrap();
    assert!(
        fw_shield
            .checks
            .iter()
            .any(|c| matches!(c.status, Severity::Warn | Severity::Critical)),
        "firewalls shield must detect missing trusted Podman subnet after reload"
    );
}

#[test]
fn regression_missing_nm_systemd_resolved_false_leaks_isp_dns() {
    let sim = SimLinuxEnv::new(DistroKind::FedoraKinoite);
    let cfg = default_test_config();
    let opts = test_opts();

    AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("bootstrap");
    sim.simulate_reboot();

    // Break NetworkManager config: write dns=none WITHOUT systemd-resolved=false
    sim.write_file(
        Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf"),
        "[main]\ndns=none\n",
        0o644,
    )
    .unwrap();

    let resolv = sim.run_cmd("resolvectl", &["status"]).unwrap();
    assert!(
        resolv.stdout.contains("192.168.1.1"),
        "expected leaked ISP DNS in resolvectl status, got:\n{}",
        resolv.stdout
    );

    let snap = AegisEngine::new(cfg).inspect_with_env(&sim);
    let dns_shield = snap.shields.iter().find(|s| s.id == "network-dns").unwrap();
    let leak_check = dns_shield
        .checks
        .iter()
        .find(|c| c.id == "dns-leaks")
        .unwrap();
    assert!(
        matches!(leak_check.status, Severity::Warn | Severity::Critical),
        "expected dns-leaks check to warn/critical when systemd-resolved=false is missing"
    );
}

#[test]
fn scoped_audit_only_scores_the_selected_shield() {
    let sim = SimLinuxEnv::new(DistroKind::FedoraKinoite);
    let engine = AegisEngine::new(default_test_config());
    let snap = engine.inspect_shield_with_env("network-dns", &sim).unwrap();
    assert_eq!(snap.shields.len(), 1);
    let shield = &snap.shields[0];
    assert_eq!(shield.id, "network-dns");
    assert_eq!(snap.overall_status, shield.status);
    assert_eq!(snap.overall_score, shield.score);
    assert_eq!(
        snap.coverage.applicable() + snap.coverage.not_applicable,
        shield.checks.len()
    );
    assert!(
        !sim.command_log()
            .iter()
            .any(|cmd| cmd.starts_with("getenforce"))
    );
    let markdown = aegis_core::report::to_markdown(&snap, None);
    assert!(markdown.contains(&shield.name));
    assert!(!markdown.contains("## Firewalls"));
}

#[test]
fn unknown_shield_does_not_run_an_audit() {
    let sim = SimLinuxEnv::new(DistroKind::Ubuntu);
    let engine = AegisEngine::new(default_test_config());
    let before = sim.command_log();
    assert!(engine.inspect_shield_with_env("unknown", &sim).is_none());
    assert_eq!(sim.command_log(), before);
}
