use super::*;

impl SimLinuxEnv {
    pub(super) fn handle_resolvectl(&self, args: &[&str]) -> Result<CmdOutput> {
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

    pub(super) fn handle_dig(&self, args: &[&str]) -> Result<CmdOutput> {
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

    pub(super) fn handle_wg(&self, args: &[&str]) -> Result<CmdOutput> {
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

    pub(super) fn handle_ip(&self, args: &[&str]) -> Result<CmdOutput> {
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

    pub(super) fn handle_chronyc(&self, args: &[&str]) -> Result<CmdOutput> {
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

    pub(super) fn handle_sysctl(&self, args: &[&str]) -> Result<CmdOutput> {
        if args.contains(&"--system") || args.contains(&"--load") {
            self.apply_sysctl_files();
            return self.ok_out("* Applying /etc/sysctl.d/99-aegis-hardening.conf ...\n");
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

    pub(super) fn handle_flatpak(&self, args: &[&str]) -> Result<CmdOutput> {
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
            // What an application comes with, without what has been taken from it.
            Some("info") => {
                let empty = Vec::new();
                let id = args.last().copied().unwrap_or("");
                let taken = st.flatpak_overrides.get(id).unwrap_or(&empty);
                let left = |key: &str, items: [&str; 2]| -> String {
                    let has = |item: &&str| !taken.contains(&format!("--no{key}={item}"));
                    items
                        .into_iter()
                        .filter(has)
                        .map(|item| format!("{item};"))
                        .collect()
                };
                self.ok_out(format!(
                    "[Context]\nsockets=wayland;{}\nfilesystems=xdg-download;{}\n",
                    left("socket", ["x11", "pulseaudio"]),
                    left("filesystem", ["home", "host"]),
                ))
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

    pub(super) fn handle_pgrep(&self, args: &[&str]) -> Result<CmdOutput> {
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
