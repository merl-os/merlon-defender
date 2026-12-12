use super::*;

impl SimLinuxEnv {
    pub(super) fn handle_firewall_cmd(&self, args: &[&str]) -> Result<CmdOutput> {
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

    pub(super) fn handle_ufw(&self, args: &[&str]) -> Result<CmdOutput> {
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

    pub(super) fn handle_nft(&self, args: &[&str]) -> Result<CmdOutput> {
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
}
