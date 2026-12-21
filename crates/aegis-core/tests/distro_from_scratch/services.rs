use super::*;

impl SimLinuxEnv {
    pub(super) fn handle_systemctl(&self, args: &[&str]) -> Result<CmdOutput> {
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
                        DistroKind::BluefinClassic
                            | DistroKind::FedoraKinoite
                            | DistroKind::FedoraWorkstation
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

    pub(super) fn handle_rpm_ostree(&self, args: &[&str]) -> Result<CmdOutput> {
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

    pub(super) fn handle_bootc(&self, args: &[&str]) -> Result<CmdOutput> {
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
}
