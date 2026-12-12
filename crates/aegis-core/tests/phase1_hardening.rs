use aegis_core::desktop_menus;
use aegis_core::env::ChrootFsEnv;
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
    if abi <= 0 {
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
    assert!(txt.contains("aegis-run --profile strict"));
    assert!(txt.contains("X-KDE-Submenu=Aegis Seguridad"));

    let removed = desktop_menus::uninstall_dolphin_menus_with_env(&env).unwrap();
    assert_eq!(removed, desktop_menus::MENU_FILES.len());
    assert!(!desktop_menus::dolphin_menus_status_with_env(&env).all_installed);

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

    watch_guard::begin_maintenance_window_with_env(30, "Aplicando DNS", &env);
    let active = watch_guard::active_maintenance_window_with_env(&env)
        .expect("maintenance window should be active");
    assert_eq!(active.reason, "Aplicando DNS");

    // Overlapping shorter lease must NOT shorten the existing window
    watch_guard::begin_maintenance_window_with_env(10, "Acción corta", &env);
    let extended = watch_guard::active_maintenance_window_with_env(&env).unwrap();
    assert!(extended.until_unix >= active.until_unix);

    let _ = fs::remove_dir_all(&root);
}
