use super::*;

impl SimLinuxEnv {
    pub(super) fn simulate_reboot(&self) {
        let mut st = self.state.lock().unwrap();
        st.pending_reboot = false;

        // Collect kargs per distro bootloader/image model
        let mut new_kargs = vec![
            "BOOT_IMAGE=/vmlinuz-6.19.11".into(),
            "ro".into(),
            "quiet".into(),
        ];
        let extra: Vec<String> = match self.distro {
            DistroKind::BluefinClassic | DistroKind::FedoraKinoite => st.staged_kargs.clone(),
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

    pub(super) fn apply_sysctl_files(&self) {
        for path in [
            "/etc/sysctl.d/99-aegis-coredump.conf",
            "/etc/sysctl.d/99-aegis-hardening.conf",
        ] {
            let text = self.read_file(Path::new(path)).unwrap_or_default();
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
        // Core pattern disabled when systemd saves none
        if self.path_exists(Path::new(
            "/etc/systemd/coredump.conf.d/99-aegis-coredump.conf",
        )) {
            let _ = self.write_file(
                Path::new("/proc/sys/kernel/core_pattern"),
                "|/bin/false\n",
                0o644,
            );
        }
    }
}
