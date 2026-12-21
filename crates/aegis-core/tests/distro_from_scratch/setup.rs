use super::*;

impl SimLinuxEnv {
    pub(super) fn new(distro: DistroKind) -> Self {
        let seq = SIM_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root_dir = std::env::temp_dir().join(format!("aegis-sim-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root_dir);
        fs::create_dir_all(&root_dir).expect("create sim root");

        let user = "alberto".to_string();
        let home = match distro {
            DistroKind::BluefinClassic | DistroKind::FedoraKinoite | DistroKind::Bluefin => {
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
            DistroKind::BluefinClassic | DistroKind::FedoraKinoite => {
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
            DistroKind::BluefinClassic
            | DistroKind::FedoraKinoite
            | DistroKind::FedoraWorkstation => {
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
            DistroKind::BluefinClassic | DistroKind::FedoraKinoite => {
                self.write_file(
                    Path::new("/etc/os-release"),
                    if self.distro==DistroKind::BluefinClassic {"ID=bluefin\nNAME=Bluefin\nIMAGE_ID=bluefin-classic\n"} else { "NAME=\"Fedora Linux\"\nVERSION=\"45 (Kinoite)\"\nID=fedora\nVARIANT_ID=kinoite\nPRETTY_NAME=\"Fedora Linux 45 (Kinoite)\"\n" },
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
}
