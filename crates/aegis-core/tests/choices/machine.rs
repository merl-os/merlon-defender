use super::*;

#[derive(Default)]
pub struct Services {
    active: BTreeSet<String>,
    enabled: BTreeSet<String>,
    /// Whoever is asked for the password closes the window.
    pub refuses: bool,
}

/// A computer with everything installed and nothing turned on.
pub struct Machine {
    files: ChrootFsEnv,
    pub services: Mutex<Services>,
    _dir: tempfile::TempDir,
}

impl Machine {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let files = ChrootFsEnv::new(dir.path().into(), true, Some("tester"));
        let machine = Self {
            files,
            services: Mutex::default(),
            _dir: dir,
        };
        let release = "ID=fedora\nVARIANT_ID=kinoite\nVERSION_ID=45\n";
        machine.put("/etc/os-release", release);
        // Those of its package.
        machine.put(FIREWALL_CONFIG, r#"{"DefaultAction":"allow"}"#);
        let rules = r#"{"SystemRules":[{"Chains":[{"Name":"mangle_output","Rules":[]}]}]}"#;
        machine.put("/etc/opensnitchd/system-fw.json", rules);
        std::fs::create_dir_all(machine.resolve_path(&machine.home_dir())).unwrap();
        machine.set(RESOLVED, true, true);
        machine.set("firewalld.service", true, true);
        machine
    }

    pub fn put(&self, path: &str, text: &str) {
        self.write_file(Path::new(path), text, 0o644).unwrap();
    }

    pub fn set(&self, unit: &str, active: bool, enabled: bool) {
        let mut services = self.services.lock().unwrap();
        for (on, units) in [(active, 0), (enabled, 1)] {
            let units = match units {
                0 => &mut services.active,
                _ => &mut services.enabled,
            };
            if on {
                units.insert(unit.into());
            } else {
                units.remove(unit);
            }
        }
    }

    pub fn systemctl(&self, args: &[&str]) {
        let (verb, unit) = (args[0], *args.last().unwrap());
        let now = args.contains(&"--now");
        let mut services = self.services.lock().unwrap();
        match verb {
            "start" | "restart" => drop(services.active.insert(unit.into())),
            "stop" => drop(services.active.remove(unit)),
            "enable" => {
                services.enabled.insert(unit.into());
                if now {
                    services.active.insert(unit.into());
                }
            }
            "disable" => {
                services.enabled.remove(unit);
                if now {
                    services.active.remove(unit);
                }
            }
            _ => {}
        }
    }

    pub fn inspect(&self) -> SystemSnapshot {
        AegisEngine::new(AegisConfig::default()).inspect_with_env(self)
    }

    pub fn status(&self, check: &str) -> Severity {
        status(&self.inspect(), check)
    }

    /// The state of a protection, as whoever turns it on leaves it.
    pub fn put_in(&self, protection: Protection, state: State) {
        let (active, enabled) = match state {
            State::Off => (false, false),
            State::Working => (true, true),
            State::Broken => (false, true),
        };
        match protection {
            Dns => {
                let dropin = "/etc/systemd/resolved.conf.d/10-blocky.conf";
                if state == State::Off {
                    self.remove_path(Path::new(dropin)).unwrap();
                } else {
                    self.put(dropin, "[Resolve]\nDNS=127.0.0.1:5354\n");
                }
                self.set(BLOCKY, active, enabled);
            }
            Vpn => self.set(VPN, active, enabled),
            Firewall => self.set(FIREWALL, active, enabled),
            Blocking | Audit => unreachable!("they are not services"),
        }
        let interface = Path::new("/sys/class/net/warp");
        if self.service_is_active(VPN, false) {
            self.put("/sys/class/net/warp/operstate", "unknown\n");
        } else {
            self.remove_path(interface).unwrap();
        }
    }

    /// What `systemd` would have done after the assistant, which only writes in a folder.
    pub fn settle(&self, choices: Wanted) {
        for (on, protection) in [
            (choices.dns, Dns),
            (choices.vpn, Vpn),
            (choices.firewall, Firewall),
        ] {
            if on {
                self.put_in(protection, State::Working);
            }
        }
    }
}

impl SystemEnv for Machine {
    fn root(&self) -> &Path {
        self.files.root()
    }
    fn home_dir(&self) -> PathBuf {
        self.files.home_dir()
    }
    fn uid(&self) -> u32 {
        self.files.uid()
    }
    fn is_container_mode(&self) -> bool {
        true
    }
    fn env_var(&self, key: &str) -> Option<String> {
        self.files.env_var(key)
    }
    fn command_exists(&self, program: &str) -> bool {
        self.files.command_exists(program)
    }
    /// Somebody asks about the connections.
    fn process_runs(&self, text: &str) -> bool {
        text == "opensnitch-ui"
    }
    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput> {
        let stdout = match (program, args) {
            ("systemctl", ["is-enabled", unit]) => {
                let services = self.services.lock().unwrap();
                let enabled = services.enabled.contains(*unit);
                if enabled { "enabled\n" } else { "disabled\n" }.to_owned()
            }
            ("firewall-cmd", ["--get-default-zone"]) => "drop\n".to_owned(),
            ("firewall-cmd", ["--get-active-zones"]) => {
                "trusted\n  sources: 10.88.0.0/16\n".to_owned()
            }
            ("resolvectl", ["dns"]) => "Global: 127.0.0.1:5354\n".to_owned(),
            ("systemctl", ["start" | "stop" | "restart" | "enable" | "disable", ..]) => {
                let refuses = self.services.lock().unwrap().refuses;
                if !refuses {
                    self.systemctl(args);
                }
                return Ok(CmdOutput {
                    success: !refuses,
                    code: if refuses { 126 } else { 0 },
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
            _ => return self.files.run_cmd(program, args),
        };
        Ok(CmdOutput {
            success: true,
            code: 0,
            stdout,
            stderr: String::new(),
        })
    }
    fn service_is_active(&self, unit: &str, _user: bool) -> bool {
        self.services.lock().unwrap().active.contains(unit)
    }
    fn http_request(&self, _: &str, _: &str, _: &str) -> Result<(u16, String)> {
        Ok((200, r#"{"enabled":true}"#.into()))
    }
}
