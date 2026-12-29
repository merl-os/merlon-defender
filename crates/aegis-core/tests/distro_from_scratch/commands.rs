use super::*;

impl SimLinuxEnv {
    pub(super) fn ok_out(&self, stdout: impl Into<String>) -> Result<CmdOutput> {
        Ok(CmdOutput {
            success: true,
            code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        })
    }

    pub(super) fn fail_out(&self, code: i32, stderr: impl Into<String>) -> Result<CmdOutput> {
        Ok(CmdOutput {
            success: false,
            code,
            stdout: String::new(),
            stderr: stderr.into(),
        })
    }

    pub(super) fn handle_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput> {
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
            "update-grub" | "sdboot-manage" | "grub-mkconfig" | "limine-mkinitcpio" => {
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
                if args.contains(&"nvidia") {
                    self.ok_out(
                        "version:        620.73.04\nsigner:         Aegis MOK Secure Boot Signer\n",
                    )
                } else {
                    self.ok_out("signer:         Fedora Kernel\n")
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
}
