use aegis_core::desktop_menus;
use aegis_core::env::{ChrootFsEnv, SystemEnv};
use aegis_core::hardening;
use aegis_core::landlock_sandbox::{
    SandboxPolicy, SandboxProfile, enforce_landlock_self, landlock_abi_version,
};
use aegis_core::privacy;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn landlock_policy_withholds_home_when_cwd_is_home() {
    let tmp = unique_temp_dir("aegis-ll-home");
    let fake_home = tmp.join("home-user");
    let work_dir = fake_home.join("work");
    fs::create_dir_all(&work_dir).unwrap();

    // When CWD == HOME, Strict must NOT expose HOME
    let policy_at_home = SandboxPolicy::for_profile(SandboxProfile::Strict, &fake_home, &fake_home);
    assert!(
        !policy_at_home.rw_paths.contains(&fake_home),
        "Strict profile must withhold $HOME when invoked from $HOME"
    );

    // When CWD is a subdirectory, Strict allows CWD but still not HOME
    let policy_at_work = SandboxPolicy::for_profile(SandboxProfile::Strict, &work_dir, &fake_home);
    assert!(policy_at_work.rw_paths.contains(&work_dir));
    assert!(!policy_at_work.rw_paths.contains(&fake_home));
    assert!(policy_at_work.restrict_tcp);
    assert!(policy_at_work.allowed_tcp_ports.is_empty());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn landlock_kernel_enforces_real_filesystem_isolation() {
    let abi = landlock_abi_version().unwrap_or(0);
    if abi < aegis_core::landlock_sandbox::MIN_LANDLOCK_ABI {
        // Kernel in CI container without Landlock LSM enabled; skip live enforcement check
        return;
    }

    let base = unique_temp_dir("aegis-ll-live");
    let allowed = base.join("allowed");
    let forbidden = base.join("forbidden");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&forbidden).unwrap();

    let ok_file = allowed.join("ok.txt");
    let secret_file = forbidden.join("secret.txt");
    fs::write(&ok_file, "hello-landlock").unwrap();
    fs::write(&secret_file, "TOP-SECRET-TOKEN").unwrap();

    // Build a strict policy that grants ONLY system RO paths + `allowed` (and NOT `/tmp` or `forbidden`)
    let mut policy = SandboxPolicy::for_profile(SandboxProfile::Strict, &allowed, &forbidden);
    policy
        .rw_paths
        .retain(|p| p != std::path::Path::new("/tmp"));

    // 1. Reading file inside allowed dir MUST succeed
    let policy_ok = policy.clone();
    let mut cmd_ok = Command::new("/bin/cat");
    cmd_ok.arg(&ok_file);
    unsafe {
        cmd_ok.pre_exec(move || {
            enforce_landlock_self(&policy_ok)
                .map(|_| ())
                .map_err(|e| std::io::Error::other(e.to_string()))
        });
    }
    let out_ok = cmd_ok.output().expect("spawn cat ok");
    assert!(
        out_ok.status.success(),
        "allowed file should be readable inside Landlock: stderr={}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out_ok.stdout), "hello-landlock");

    // 2. Reading file inside forbidden dir MUST be blocked by Linux Landlock LSM
    let policy_deny = policy;
    let mut cmd_deny = Command::new("/bin/cat");
    cmd_deny.arg(&secret_file);
    unsafe {
        cmd_deny.pre_exec(move || {
            enforce_landlock_self(&policy_deny)
                .map(|_| ())
                .map_err(|e| std::io::Error::other(e.to_string()))
        });
    }
    let out_deny = cmd_deny.output().expect("spawn cat forbidden");
    assert!(
        !out_deny.status.success(),
        "forbidden file MUST be denied by Landlock kernel LSM!"
    );
    assert!(
        !String::from_utf8_lossy(&out_deny.stdout).contains("TOP-SECRET-TOKEN"),
        "secret content must never leak"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn dolphin_menus_install_status_and_uninstall_roundtrip() {
    let root = unique_temp_dir("aegis-dolphin-test");
    let env = ChrootFsEnv::new(root.clone(), true, Some("tester"));

    let before = desktop_menus::dolphin_menus_status_with_env(&env);
    assert!(!before.all_installed);

    let after = desktop_menus::install_dolphin_menus_with_env(&env).unwrap();
    assert!(after.all_installed);
    assert_eq!(after.entries.len(), desktop_menus::MENU_FILES.len());

    let run_menu = root.join("home/tester/.local/share/kio/servicemenus/aegis-run-sandbox.desktop");
    let txt = fs::read_to_string(&run_menu).unwrap();
    assert!(txt.contains("aegis-run --profile strict --desktop"));
    assert!(txt.contains("--profile media --desktop -- %f"));
    assert!(txt.contains("--desktop --allow-tcp 443"));
    assert!(!txt.contains("--allow-net"));
    assert!(txt.contains("X-KDE-Submenu=Security\nX-KDE-Submenu[es]=Seguridad\n"));

    let removed = desktop_menus::uninstall_dolphin_menus_with_env(&env).unwrap();
    assert_eq!(removed, desktop_menus::MENU_FILES.len());
    assert!(!desktop_menus::dolphin_menus_status_with_env(&env).all_installed);

    // The system package installs them for every account.
    let system_dir = root.join("usr/share/kio/servicemenus");
    fs::create_dir_all(&system_dir).unwrap();
    for file in desktop_menus::MENU_FILES {
        fs::write(system_dir.join(file), "").unwrap();
    }
    let packaged = desktop_menus::dolphin_menus_status_with_env(&env);
    assert!(packaged.all_installed);
    assert_eq!(packaged.directory, desktop_menus::SYSTEM_SERVICEMENUS_DIR);
    // Removing the ones of the account never touches the ones of the system.
    assert_eq!(
        desktop_menus::uninstall_dolphin_menus_with_env(&env).unwrap(),
        0
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn the_strictest_ptrace_is_kept() {
    let root = unique_temp_dir("aegis-ptrace-test");
    let env = ChrootFsEnv::new(root.clone(), true, Some("tester"));
    let ptrace = std::path::Path::new("/proc/sys/kernel/yama/ptrace_scope");
    for (current, wanted) in [("0\n", "2"), ("2\n", "2"), ("3\n", "3")] {
        env.write_file(ptrace, current, 0o644).unwrap();
        let conf = hardening::render_hardening_sysctl_conf(&env);
        assert!(conf.contains(&format!("\nkernel.yama.ptrace_scope = {wanted}\n")));
        assert!(conf.contains("\nnet.ipv4.conf.all.accept_redirects = 0\n"));
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn hardening_sysctl_and_mac_randomization_roundtrip() {
    let root = unique_temp_dir("aegis-harden-test");
    let env = ChrootFsEnv::new(root.clone(), true, Some("tester"));

    let before = hardening::inspect_hardening_with_env(&env);
    assert!(!before.sysctl_config_present);
    assert_eq!(before.sysctl_compliant_count, 0);
    assert!(!before.mac_randomization.enabled);

    let out = hardening::apply_sysctl_hardening_with_env(false, &env).unwrap();
    assert!(out.success);

    let mac_on = hardening::set_mac_randomization_with_env(true, false, &env).unwrap();
    assert!(mac_on.success);

    let after = hardening::inspect_hardening_with_env(&env);
    assert!(after.sysctl_config_present);
    assert_eq!(after.sysctl_compliant_count, after.sysctl_total_count);
    assert!(after.mac_randomization.enabled);
    assert!(after.mac_randomization.wifi_scan_random);
    assert_eq!(
        after.mac_randomization.wifi_cloned_mac.as_deref(),
        Some("stable")
    );
    assert_eq!(
        after.mac_randomization.ethernet_cloned_mac.as_deref(),
        Some("preserve")
    );

    let mac_off = hardening::set_mac_randomization_with_env(false, false, &env).unwrap();
    assert!(mac_off.success);
    assert!(
        !hardening::inspect_hardening_with_env(&env)
            .mac_randomization
            .enabled
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn ipv6_leak_analyzer_detects_leaks_and_safe_configs() {
    // Leak: VPN warp active, default IPv6 leaves via enp5s0
    let leak_routes = "fe80::/64 dev enp5s0 proto kernel metric 1024\n\
                       2a02:1234::/64 dev enp5s0 proto ra metric 100\n\
                       default via fe80::1 dev enp5s0 proto ra metric 100\n";
    let res_leak = hardening::analyze_ipv6_routes(leak_routes, Some("warp".into()), false);
    assert!(res_leak.leaking);
    assert_eq!(res_leak.non_vpn_v6_routes.len(), 2);

    // Safe: VPN warp active, default IPv6 routed through warp, only link-local on enp5s0
    let safe_routes = "fe80::/64 dev enp5s0 proto kernel metric 1024\n\
                       default dev warp metric 100\n";
    let res_safe = hardening::analyze_ipv6_routes(safe_routes, Some("warp".into()), false);
    assert!(!res_safe.leaking);

    // Safe: IPv6 disabled globally
    let res_disabled = hardening::analyze_ipv6_routes(leak_routes, Some("warp".into()), true);
    assert!(!res_disabled.leaking);
}

#[test]
fn privacy_config_and_parsers_work() {
    let root = unique_temp_dir("aegis-privacy-test");
    let env = ChrootFsEnv::new(root.clone(), true, Some("tester"));

    let default_cfg = privacy::load_privacy_config_with_env(&env);
    assert_eq!(default_cfg.clipboard_autoclear_secs, 0);
    assert_eq!(default_cfg.bluetooth_auto_off_mins, 0);

    let custom = privacy::PrivacyConfig {
        clipboard_autoclear_secs: 30,
        bluetooth_auto_off_mins: 10,
    };
    privacy::save_privacy_config_with_env(&custom, &env).unwrap();
    assert_eq!(privacy::load_privacy_config_with_env(&env), custom);

    let timer = privacy::clipboard_timer_with_env(&env);
    assert_eq!(timer.seconds, 30);
    assert!(!timer.watched, "nobody clears it without aegis-watchd");

    assert_eq!(privacy::hash_clipboard_bytes(b""), 0);
    let h1 = privacy::hash_clipboard_bytes(b"secret-pass-1");
    let h2 = privacy::hash_clipboard_bytes(b"secret-pass-2");
    assert_ne!(h1, 0);
    assert_ne!(h1, h2);

    let bt_show = "Controller AA:BB:CC:DD:EE:FF (public)\n\tPowered: yes\n\tDiscoverable: no\n";
    let bt_conn = "Device 11:22:33:44:55:66 Sony WH-1000XM5\n";
    let bt = privacy::parse_bluetooth_show(bt_show, bt_conn);
    assert!(bt.available);
    assert!(bt.powered);
    assert!(!bt.discoverable);
    assert_eq!(bt.connected_devices, vec!["Sony WH-1000XM5"]);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn watch_guard_boot_grace_and_maintenance_lease_work() {
    use aegis_core::watch_guard;

    // 1. Boot evaluation: starting or uptime < 90s => booting = true
    let b1 = watch_guard::evaluate_boot_state("starting", 120, 90);
    assert!(b1.booting);
    assert_eq!(b1.grace_remaining_secs, 0);

    let b2 = watch_guard::evaluate_boot_state("running", 25, 90);
    assert!(b2.booting);
    assert_eq!(b2.grace_remaining_secs, 65);

    let b3 = watch_guard::evaluate_boot_state("running", 120, 90);
    assert!(!b3.booting);
    assert_eq!(b3.grace_remaining_secs, 0);

    // 2. Maintenance lease in a non-container sysroot
    let root = unique_temp_dir("aegis-maint-test");
    let env = ChrootFsEnv::new(root.clone(), false, Some("tester"));
    assert!(watch_guard::active_maintenance_window_with_env(&env).is_none());

    watch_guard::begin_maintenance_window_with_env(30, "Applying DNS", &env);
    let active = watch_guard::active_maintenance_window_with_env(&env)
        .expect("maintenance window should be active");
    assert_eq!(active.reason, "Applying DNS");

    // Overlapping shorter lease must NOT shorten the existing window
    watch_guard::begin_maintenance_window_with_env(10, "Short action", &env);
    let extended = watch_guard::active_maintenance_window_with_env(&env).unwrap();
    assert!(extended.until_unix >= active.until_unix);

    // One that never ends is not believed
    let endless = watch_guard::MaintenanceWindow {
        until_unix: u64::MAX,
        reason: "Forever".into(),
    };
    let path = watch_guard::maintenance_file_path_with_env(&env);
    env.write_file(&path, &serde_json::to_string(&endless).unwrap(), 0o600)
        .unwrap();
    assert!(watch_guard::active_maintenance_window_with_env(&env).is_none());

    // 3. Suspend/resume detection via CLOCK_MONOTONIC vs CLOCK_BOOTTIME delta
    let mut detector = watch_guard::ResumeDetector::new();
    assert_eq!(detector.observe_sample(100.0, 100.0), None);
    // Normal awake progress (+60s monotonic, +60.2s boottime) -> no resume
    assert_eq!(detector.observe_sample(160.0, 160.2), None);
    // Woke from 3600s sleep (+15s monotonic, +3615s boottime) -> detected!
    assert_eq!(detector.observe_sample(175.0, 3775.2), Some(3600));
    // Next awake tick returns None again
    assert_eq!(detector.observe_sample(190.0, 3790.2), None);

    // 4. Declarative per-check debounce policy
    let chrony_sync_warn = aegis_core::model::CheckResult::warn(
        "chrony-nts",
        "Chrony",
        "chronyd.service configured with NTS but cannot reach any NTS time server",
        "Check network",
        25,
    );
    assert_eq!(watch_guard::check_debounce_secs(&chrony_sync_warn), 300);

    let chrony_cfg_warn = aegis_core::model::CheckResult::warn(
        "chrony-nts",
        "Chrony",
        "chronyd.service is not using NTS-authenticated time servers",
        "Configure NTS",
        25,
    );
    assert_eq!(watch_guard::check_debounce_secs(&chrony_cfg_warn), 12);

    let dns_warn = aegis_core::model::CheckResult::warn(
        "dns-leaks",
        "DNS",
        "Per-link DNS detected",
        "Fix DNS",
        25,
    );
    assert_eq!(watch_guard::check_debounce_secs(&dns_warn), 12);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn chrony_nts_check_avoids_false_warning_during_sync_and_warmup() {
    use aegis_core::config::AegisConfig;
    use aegis_core::env::SystemEnv;
    use aegis_core::model::{DistroKind, PlatformInfo, Severity};
    use aegis_core::shields::Shield;
    use aegis_core::shields::network_dns::NetworkDnsShield;
    use aegis_core::sys::CmdOutput;
    use anyhow::Result;
    use std::path::Path;

    struct ChronyTestEnv {
        root: PathBuf,
        chrony_active: bool,
        sources_out: String,
        uptime_secs: u64,
        service_enter_unix: u64,
    }

    impl SystemEnv for ChronyTestEnv {
        fn root(&self) -> &Path {
            &self.root
        }
        fn home_dir(&self) -> PathBuf {
            self.root.join("home/tester")
        }
        fn uid(&self) -> u32 {
            1000
        }
        fn env_var(&self, _key: &str) -> Option<String> {
            None
        }
        fn command_exists(&self, cmd: &str) -> bool {
            matches!(cmd, "chronyc" | "systemctl")
        }
        fn read_file(&self, path: &Path) -> Result<String> {
            if path == Path::new("/proc/uptime") {
                return Ok(format!("{}.00 0.00\n", self.uptime_secs));
            }
            if path == Path::new("/etc/chrony.conf") {
                return Ok("server time.cloudflare.com iburst nts\n".into());
            }
            Err(anyhow::anyhow!("not found"))
        }
        fn service_is_active(&self, unit: &str, _user: bool) -> bool {
            unit == "chronyd.service" && self.chrony_active
        }
        fn run_cmd(&self, cmd: &str, args: &[&str]) -> Result<CmdOutput> {
            let ok = |stdout: String| {
                Ok(CmdOutput {
                    success: true,
                    code: 0,
                    stdout,
                    stderr: String::new(),
                })
            };
            match cmd {
                "chronyc" if args.contains(&"sources") => ok(self.sources_out.clone()),
                "systemctl" if args.contains(&"is-system-running") => ok("running\n".into()),
                "systemctl" if args.contains(&"ActiveEnterTimestamp") => {
                    ok(format!("@{}\n", self.service_enter_unix))
                }
                _ => Ok(CmdOutput {
                    success: false,
                    code: 1,
                    stdout: String::new(),
                    stderr: String::new(),
                }),
            }
        }
        fn http_request(&self, _addr: &str, _method: &str, _path: &str) -> Result<(u16, String)> {
            Err(anyhow::anyhow!("unused"))
        }
    }

    let root = unique_temp_dir("aegis-chrony-test");
    let cfg = AegisConfig::default();
    let platform = PlatformInfo {
        hostname: "test-host".into(),
        os_pretty: "Fedora Kinoite".into(),
        kernel: "6.14".into(),
        is_ostree: true,
        has_systemd: true,
        has_flatpak: true,
        has_firmware_attributes: false,
        gpu_vendor: "none".into(),
        distro_kind: DistroKind::FedoraKinoite,
        is_bootc: false,
        inbound_firewall: aegis_core::model::InboundFirewall::Firewalld,
        mac_system: aegis_core::model::MacSystem::Selinux,
    };

    let run = |env: &ChronyTestEnv| {
        NetworkDnsShield
            .inspect_with_env(&cfg, &platform, env)
            .checks
            .into_iter()
            .find(|c| c.id == "chrony-nts")
            .unwrap()
    };

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 1. After wake-from-suspend: no `^*` yet, but source has reach > 0 -> OK (synchronizing)
    let converging = ChronyTestEnv {
        root: root.clone(),
        chrony_active: true,
        sources_out: "^? time.cloudflare.com 3 6 7 8 +100us[ +100us] +/- 12ms\n".into(),
        uptime_secs: 3600,
        service_enter_unix: now_unix.saturating_sub(3500),
    };
    let chk = run(&converging);
    assert_eq!(chk.status, Severity::Ok);
    assert!(chk.detail.contains("synchronizing"));

    // 2. Just restarted/configured (< 5 min ago): reach == 0 -> still OK (warm-up)
    let warming = ChronyTestEnv {
        root: root.clone(),
        chrony_active: true,
        sources_out: "^? time.cloudflare.com 0 6 0 - +0ns[ +0ns] +/- 0ns\n".into(),
        uptime_secs: 1000,
        service_enter_unix: now_unix.saturating_sub(50),
    };
    let chk = run(&warming);
    assert_eq!(chk.status, Severity::Ok);
    assert!(chk.detail.contains("synchronizing"));

    // 3. Long after startup (> 5 min) with all sources unreachable (reach == 0) -> Warn
    let broken = ChronyTestEnv {
        root: root.clone(),
        chrony_active: true,
        sources_out: "^? time.cloudflare.com 0 6 0 - +0ns[ +0ns] +/- 0ns\n".into(),
        uptime_secs: 1000,
        service_enter_unix: now_unix.saturating_sub(900),
    };
    let chk = run(&broken);
    assert_eq!(chk.status, Severity::Warn);
    assert!(chk.detail.contains("cannot reach"));

    let _ = fs::remove_dir_all(&root);
}
