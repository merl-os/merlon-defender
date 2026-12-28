use aegis_core::config::AegisConfig;
use aegis_core::env::SystemEnv;
use aegis_core::opensnitch_config::{
    Asker, OPENSNITCH_CONFIG_PATH, OPENSNITCH_RULES_DIR, OPENSNITCH_SYSTEM_FW_PATH,
    OpenSnitchAction, OpenSnitchDuration, OpenSnitchFirewallBackend, OpenSnitchLogLevel,
    OpenSnitchSettings, ProcMonitorMethod, RuleChange, RuleDraft, RuleKind,
    apply_opensnitch_settings_with_env, change_opensnitch_rule_with_env,
    control_opensnitch_service_with_env, delete_opensnitch_rule_with_env,
    inspect_opensnitch_state_with_env, merge_opensnitch_config, parse_opensnitch_settings,
    validate_rule_filename,
};
use aegis_core::sys::CmdOutput;
use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct MockOpenSnitchEnv {
    root: PathBuf,
    daemon_active: AtomicBool,
    enabled_at_boot: AtomicBool,
    ui_running: AtomicBool,
    recorded_priv_cmds: Mutex<Vec<String>>,
}

impl MockOpenSnitchEnv {
    fn new(name: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("aegis-os-test-{name}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create test sysroot");
        Self {
            root,
            daemon_active: AtomicBool::new(true),
            enabled_at_boot: AtomicBool::new(true),
            ui_running: AtomicBool::new(true),
            recorded_priv_cmds: Mutex::new(Vec::new()),
        }
    }

    fn priv_cmds(&self) -> Vec<String> {
        self.recorded_priv_cmds.lock().unwrap().clone()
    }
}

impl Drop for MockOpenSnitchEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl SystemEnv for MockOpenSnitchEnv {
    fn root(&self) -> &Path {
        &self.root
    }

    fn home_dir(&self) -> PathBuf {
        PathBuf::from("/home/tester")
    }

    fn uid(&self) -> u32 {
        1000
    }

    fn env_var(&self, key: &str) -> Option<String> {
        (key == "XDG_RUNTIME_DIR").then(|| "/run/user/1000".into())
    }

    fn command_exists(&self, _program: &str) -> bool {
        true
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput> {
        if program == "systemctl" && args.first() == Some(&"is-enabled") {
            let en = self.enabled_at_boot.load(Ordering::Relaxed);
            return Ok(CmdOutput {
                success: en,
                code: if en { 0 } else { 1 },
                stdout: if en {
                    "enabled\n".into()
                } else {
                    "disabled\n".into()
                },
                stderr: String::new(),
            });
        }
        if program == "pgrep" {
            let ui = self.ui_running.load(Ordering::Relaxed);
            return Ok(CmdOutput {
                success: ui,
                code: if ui { 0 } else { 1 },
                stdout: if ui { "12345\n".into() } else { String::new() },
                stderr: String::new(),
            });
        }
        Ok(CmdOutput {
            success: true,
            code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    }

    fn run_privileged(
        &self,
        program: &str,
        args: &[&str],
        _prefer_pkexec: bool,
    ) -> Result<CmdOutput> {
        self.recorded_priv_cmds
            .lock()
            .unwrap()
            .push(format!("{program} {}", args.join(" ")));
        Ok(CmdOutput {
            success: true,
            code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    }

    fn service_is_active(&self, unit: &str, user: bool) -> bool {
        !user && unit == "opensnitch.service" && self.daemon_active.load(Ordering::Relaxed)
    }

    fn http_request(&self, _addr: &str, _method: &str, _path: &str) -> Result<(u16, String)> {
        anyhow::bail!("unused")
    }
}

#[test]
fn merge_preserves_unknown_fields_and_updates_settings_cleanly() {
    let existing = r#"{
  "Server": {
    "Address": "unix:///tmp/osui.sock",
    "LogFile": "/var/log/opensnitchd.log"
  },
  "DefaultAction": "allow",
  "DefaultDuration": "once",
  "InterceptUnknown": false,
  "ProcMonitorMethod": "proc",
  "LogLevel": 2,
  "Firewall": "iptables",
  "FwOptions": {
    "ConfigPath": "/etc/opensnitchd/system-fw.json",
    "MonitorInterval": "15s",
    "QueueBypass": false
  },
  "Rules": {
    "Path": "/etc/opensnitchd/rules/",
    "EnableChecksums": false
  },
  "Ebpf": {
    "EventsWorkers": 8
  },
  "Stats": {
    "MaxEvents": 250
  },
  "Internal": {
    "GCPercent": 100,
    "FlushConnsOnStart": false
  }
}"#;

    let target = OpenSnitchSettings {
        default_action: OpenSnitchAction::Deny,
        default_duration: OpenSnitchDuration::UntilRestart,
        intercept_unknown: true,
        proc_monitor_method: ProcMonitorMethod::Ebpf,
        firewall_backend: OpenSnitchFirewallBackend::Nftables,
        queue_bypass: true,
        enable_checksums: true,
        flush_conns_on_start: true,
        log_level: OpenSnitchLogLevel::Warning,
    };

    let merged = merge_opensnitch_config(Some(existing), &target).expect("merge ok");
    let parsed = parse_opensnitch_settings(&merged);
    assert_eq!(parsed, target);

    // Ensure untouched fields were preserved!
    assert!(merged.contains("unix:///tmp/osui.sock"));
    assert!(merged.contains("\"EventsWorkers\": 8"));
    assert!(merged.contains("\"MaxEvents\": 250"));
    assert!(merged.contains("\"GCPercent\": 100"));
    assert!(merged.contains("/etc/opensnitchd/system-fw.json"));
}

#[test]
fn rule_validator_and_service_controls_work() {
    assert!(validate_rule_filename("allow-always-simple-app.json").is_ok());
    assert!(validate_rule_filename("../etc/passwd").is_err());
    assert!(validate_rule_filename("bad/path.json").is_err());
    assert!(validate_rule_filename("notjson.txt").is_err());
    assert!(validate_rule_filename("bad;rm.json").is_err());

    let env = MockOpenSnitchEnv::new("svc");
    assert!(control_opensnitch_service_with_env("stop", false, &env).success);
    assert!(control_opensnitch_service_with_env("start", false, &env).success);
    assert!(control_opensnitch_service_with_env("enable", false, &env).success);
    assert!(control_opensnitch_service_with_env("disable", false, &env).success);
    assert!(control_opensnitch_service_with_env("restart", false, &env).success);

    assert_eq!(
        env.priv_cmds(),
        vec![
            "systemctl stop opensnitch.service",
            "systemctl start opensnitch.service",
            "systemctl enable --now opensnitch.service",
            "systemctl disable opensnitch.service",
            "systemctl restart opensnitch.service",
        ]
    );
}

#[test]
fn apply_inspect_and_delete_rule_full_roundtrip() {
    let cfg = AegisConfig::default();
    let env = MockOpenSnitchEnv::new("roundtrip");

    // Seed system-fw.json with WARP exclusion + 3 sample rules
    env.write_file(
        Path::new(OPENSNITCH_SYSTEM_FW_PATH),
        r#"{"Enabled":true,"daddr":"162.159.192.1","dport":"2408"}"#,
        0o644,
    )
    .unwrap();
    env.write_file(
        Path::new(&format!("{OPENSNITCH_RULES_DIR}/000-allow-localhost.json")),
        "{}",
        0o600,
    )
    .unwrap();
    env.write_file(
        Path::new(&format!(
            "{OPENSNITCH_RULES_DIR}/allow-always-simple-firefox.json"
        )),
        "{}",
        0o600,
    )
    .unwrap();
    env.write_file(
        Path::new(&format!(
            "{OPENSNITCH_RULES_DIR}/deny-always-simple-telemetry.json"
        )),
        "{}",
        0o600,
    )
    .unwrap();

    let target = OpenSnitchSettings {
        default_action: OpenSnitchAction::Reject,
        default_duration: OpenSnitchDuration::Always,
        intercept_unknown: true,
        proc_monitor_method: ProcMonitorMethod::Ebpf,
        firewall_backend: OpenSnitchFirewallBackend::Nftables,
        queue_bypass: true,
        enable_checksums: false,
        flush_conns_on_start: true,
        log_level: OpenSnitchLogLevel::Info,
    };

    let out = apply_opensnitch_settings_with_env(&target, false, &env);
    assert!(out.success, "{}", out.message);
    assert!(env.path_exists(Path::new(OPENSNITCH_CONFIG_PATH)));

    let st = inspect_opensnitch_state_with_env(&cfg, &env);
    assert!(st.daemon_active);
    assert!(st.enabled_at_boot);
    assert_eq!(st.asked_by, Some(Asker::OpenSnitch));
    assert!(st.config_present);
    assert!(st.warp_exclusion_ok);
    assert_eq!(st.settings, target);
    assert_eq!(st.rules.len(), 3);
    assert_eq!(st.deny_rule_count(), 1);
    assert!(st.rules.iter().any(|r| r.kind == RuleKind::System));
    assert!(st.rules.iter().any(|r| r.kind == RuleKind::Allow));
    assert!(st.rules.iter().any(|r| r.kind == RuleKind::Deny));

    // Delete deny rule and re-inspect
    let del = delete_opensnitch_rule_with_env("deny-always-simple-telemetry.json", false, &env);
    assert!(del.success, "{}", del.message);
    let st2 = inspect_opensnitch_state_with_env(&cfg, &env);
    assert_eq!(st2.rules.len(), 2);
    assert_eq!(st2.deny_rule_count(), 0);
}

#[test]
fn when_security_asks_the_rules_say_what_they_do() {
    let env = MockOpenSnitchEnv::new("asked-by-security");
    env.ui_running.store(false, Ordering::Relaxed);
    let write = |path: &str, text: &str| env.write_file(Path::new(path), text, 0o600).unwrap();
    for name in ["000-allow-localhost", "mine", "unknown"] {
        write(&format!("{OPENSNITCH_RULES_DIR}/{name}.json"), "{}");
    }
    let rule = |name: &str, path: &str| {
        serde_json::json!({"name": name, "enabled": true, "action": "deny", "duration": "always",
            "path": path, "flatpak": null, "address": "example.org", "more": false})
    };
    let mut temporary = rule("for-now", "/usr/bin/ssh");
    temporary["duration"] = "until restart".into();
    let rules = [
        rule("000-allow-localhost", ""),
        rule("mine", "/usr/bin/curl"),
        rule("removed", "/usr/bin/wget"),
        temporary,
    ];
    let attended = serde_json::json!({"monitor": 4242, "rules": rules}).to_string();
    write("/run/user/1000/aegis/firewall.json", &attended);
    let inspect = || inspect_opensnitch_state_with_env(&AegisConfig::default(), &env);

    // The process has ended, or it is another one that has its number now.
    assert_eq!(inspect().asked_by, None);
    write("/proc/4242/comm", "bash\n");
    assert_eq!(inspect().asked_by, None);
    assert!(inspect().rules.iter().all(|rule| rule.rule.is_none()));

    write("/proc/4242/comm", "aegis-watchd\n");
    let state = inspect();
    assert_eq!(state.asked_by, Some(Asker::Security));
    let told: Vec<_> = state
        .rules
        .iter()
        .map(|rule| {
            (
                rule.kind,
                rule.rule.as_ref().and_then(|r| r.path.as_deref()),
            )
        })
        .collect();
    let expected = [
        (RuleKind::System, Some("")),
        (RuleKind::Deny, Some("/usr/bin/curl")),
        (RuleKind::Allow, None),
    ];
    assert_eq!(told, expected);
    let temporary: Vec<_> = state.temporary.iter().map(|rule| &*rule.name).collect();
    assert_eq!(temporary, ["for-now"]);

    env.ui_running.store(true, Ordering::Relaxed);
    assert_eq!(inspect().asked_by, Some(Asker::OpenSnitch));
}

#[test]
fn a_rule_is_written_replaced_and_turned_off() {
    let env = MockOpenSnitchEnv::new("rules");
    let draft = RuleDraft {
        allow: true,
        path: Some("/usr/bin/mail".into()),
        flatpak: None,
        address: Some("*.example.org".into()),
        port: None,
        protocol: None,
        precedence: false,
    };
    let change = |change: RuleChange| change_opensnitch_rule_with_env(&change, false, &env);
    let save = |rule: &RuleDraft, replaces: Option<&str>| {
        change(RuleChange::Save {
            rule: rule.clone(),
            replaces: replaces.map(str::to_owned),
        })
    };
    let files = || {
        let state = inspect_opensnitch_state_with_env(&AegisConfig::default(), &env);
        let names = state.rules.into_iter().map(|rule| rule.filename);
        names.collect::<Vec<_>>()
    };
    let read = |file: &str| -> serde_json::Value {
        let path = format!("{OPENSNITCH_RULES_DIR}/{file}");
        serde_json::from_str(&env.read_file(Path::new(&path)).unwrap()).unwrap()
    };
    assert!(save(&draft, None).success);
    let first = "allow-always-list-usr-bin-mail-example-org.json";
    assert_eq!(files(), [first]);
    assert_eq!(read(first)["name"], first.trim_end_matches(".json"));

    // Saving it again as it was does not leave two of them, and neither does another name.
    assert!(save(&draft, Some(first)).success);
    assert_eq!(files(), [first]);
    let blocked = RuleDraft {
        allow: false,
        ..draft.clone()
    };
    assert!(save(&blocked, Some(first)).success);
    let second = "deny-always-list-usr-bin-mail-example-org.json";
    assert_eq!(files(), [second]);
    assert!(save(&blocked, None).success);
    assert_eq!(files().len(), 2);

    let switch = |file: &str, on| {
        change(RuleChange::Switch {
            filename: file.into(),
            on,
        })
    };
    assert!(switch(second, false).success);
    assert_eq!(read(second)["enabled"], false);
    assert!(switch(second, true).success);
    assert_eq!(read(second)["enabled"], true);
    for file in ["gone.json", "000-allow-localhost.json", "../x.json"] {
        assert!(!switch(file, false).success, "{file}");
        assert!(!save(&draft, Some(file)).success || file == "gone.json");
    }
    let nothing = RuleDraft {
        path: None,
        address: None,
        ..draft
    };
    assert!(!save(&nothing, None).success);
}
