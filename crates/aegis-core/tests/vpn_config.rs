use aegis_core::config::AegisConfig;
use aegis_core::env::SystemEnv;
use aegis_core::sys::CmdOutput;
use aegis_core::vpn_config::{
    VPN_CIDRS_CONF_PATH, VPN_CIDRS_NFT_PATH, VPN_CIDRS_SERVICE_PATH, VpnMode,
    add_cidr_vpn_bypass_with_env, apply_vpn_mode_with_env, flatpak_slice_dropin_path,
    inspect_vpn_state_with_env, normalize_ipv4_cidr, remove_cidr_vpn_bypass_with_env,
    render_cidr_nft_table, set_desktop_vpn_bypass_with_env, set_flatpak_vpn_bypass_with_env,
    set_vpn_active_with_env, validate_desktop_filename, validate_flatpak_id, vpnbypass_slice_path,
};
use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct MockVpnEnv {
    root: PathBuf,
    warp_active: AtomicBool,
    warp_enabled: AtomicBool,
    bypass_slice_active: AtomicBool,
    recorded_priv_cmds: Mutex<Vec<String>>,
}

impl MockVpnEnv {
    fn new(name: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("aegis-vpn-test-{name}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create test sysroot");
        Self {
            root,
            warp_active: AtomicBool::new(true),
            warp_enabled: AtomicBool::new(true),
            bypass_slice_active: AtomicBool::new(true),
            recorded_priv_cmds: Mutex::new(Vec::new()),
        }
    }

    fn set_warp_state(&self, active: bool, enabled: bool) {
        self.warp_active.store(active, Ordering::Relaxed);
        self.warp_enabled.store(enabled, Ordering::Relaxed);
    }

    fn priv_cmds(&self) -> Vec<String> {
        self.recorded_priv_cmds.lock().unwrap().clone()
    }
}

impl Drop for MockVpnEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl SystemEnv for MockVpnEnv {
    fn root(&self) -> &Path {
        &self.root
    }

    fn home_dir(&self) -> PathBuf {
        PathBuf::from("/home/tester")
    }

    fn uid(&self) -> u32 {
        1000
    }

    fn env_var(&self, _key: &str) -> Option<String> {
        None
    }

    fn command_exists(&self, _program: &str) -> bool {
        true
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput> {
        if program == "systemctl" && args.first() == Some(&"is-enabled") {
            let enabled = self.warp_enabled.load(Ordering::Relaxed);
            return Ok(CmdOutput {
                success: enabled,
                code: if enabled { 0 } else { 1 },
                stdout: if enabled {
                    "enabled\n".into()
                } else {
                    "disabled\n".into()
                },
                stderr: String::new(),
            });
        }
        if program == "flatpak" && args.first() == Some(&"list") {
            return Ok(CmdOutput {
                success: true,
                code: 0,
                stdout: "org.qbittorrent.qBittorrent\tqBittorrent\norg.mozilla.firefox\tFirefox\ncom.valvesoftware.Steam\tSteam\n".into(),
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
        if !user && unit == "wg-quick@warp.service" {
            self.warp_active.load(Ordering::Relaxed)
        } else if user && unit == "vpnbypass.slice" {
            self.bypass_slice_active.load(Ordering::Relaxed)
        } else {
            false
        }
    }

    fn http_request(&self, _addr: &str, _method: &str, _path: &str) -> Result<(u16, String)> {
        anyhow::bail!("unused")
    }
}

#[test]
fn validators_reject_malicious_inputs_and_normalize_cidrs() {
    assert!(validate_flatpak_id("org.qbittorrent.qBittorrent").is_ok());
    assert!(validate_flatpak_id("com.valvesoftware.Steam").is_ok());
    assert!(validate_flatpak_id("../etc/passwd").is_err());
    assert!(validate_flatpak_id("bad id; rm -rf /").is_err());
    assert!(validate_flatpak_id("nodot").is_err());

    assert!(validate_desktop_filename("rquickshare.desktop").is_ok());
    assert!(validate_desktop_filename("../evil.desktop").is_err());
    assert!(validate_desktop_filename("notadesktop").is_err());

    assert_eq!(normalize_ipv4_cidr("1.2.3.4").unwrap(), "1.2.3.4/32");
    assert_eq!(
        normalize_ipv4_cidr("198.51.100.0/24").unwrap(),
        "198.51.100.0/24"
    );
    assert_eq!(
        normalize_ipv4_cidr("198.51.100.99/24").unwrap(),
        "198.51.100.0/24"
    );
    assert!(normalize_ipv4_cidr("1.2.3.4/33").is_err());
    assert!(normalize_ipv4_cidr("1.2.3.4; drop").is_err());
    assert!(normalize_ipv4_cidr("not-an-ip").is_err());
}

#[test]
fn vpn_modes_and_quick_connect_issue_expected_systemctl_commands() {
    let cfg = AegisConfig::default();
    let env = MockVpnEnv::new("modes");

    // Simulate interface present
    env.write_file(Path::new("/sys/class/net/warp/operstate"), "unknown", 0o644)
        .unwrap();

    env.set_warp_state(true, true);
    let st = inspect_vpn_state_with_env(&cfg, &env);
    assert_eq!(st.mode, VpnMode::GlobalAlwaysOn);
    assert!(st.active && st.enabled_at_boot && st.interface_up);

    env.set_warp_state(true, false);
    let st = inspect_vpn_state_with_env(&cfg, &env);
    assert_eq!(st.mode, VpnMode::OnDemand);

    env.set_warp_state(false, false);
    let st = inspect_vpn_state_with_env(&cfg, &env);
    assert_eq!(st.mode, VpnMode::Disabled);

    assert!(set_vpn_active_with_env(false, &cfg, false, &env).success);
    assert!(set_vpn_active_with_env(true, &cfg, false, &env).success);
    assert!(apply_vpn_mode_with_env(VpnMode::GlobalAlwaysOn, &cfg, false, &env).success);
    assert!(apply_vpn_mode_with_env(VpnMode::OnDemand, &cfg, false, &env).success);
    assert!(apply_vpn_mode_with_env(VpnMode::Disabled, &cfg, false, &env).success);

    let cmds = env.priv_cmds();
    assert_eq!(
        cmds,
        vec![
            "systemctl stop wg-quick@warp.service",
            "systemctl start wg-quick@warp.service",
            "systemctl enable --now wg-quick@warp.service",
            "systemctl disable wg-quick@warp.service",
            "systemctl disable --now wg-quick@warp.service",
        ]
    );
}

#[test]
fn flatpak_and_desktop_and_cidr_exceptions_full_roundtrip() {
    let cfg = AegisConfig::default();
    let env = MockVpnEnv::new("exceptions");
    let home = env.home_dir();

    // 1. Flatpak bypass add + inspect + remove
    let add_fp = set_flatpak_vpn_bypass_with_env("org.qbittorrent.qBittorrent", true, &cfg, &env);
    assert!(add_fp.success, "{}", add_fp.message);
    assert!(env.path_exists(&vpnbypass_slice_path(&home, &cfg)));
    assert!(env.path_exists(&flatpak_slice_dropin_path(
        &home,
        "org.qbittorrent.qBittorrent"
    )));

    let st = inspect_vpn_state_with_env(&cfg, &env);
    assert_eq!(st.bypassed_flatpak_count(), 1);
    assert!(
        st.flatpak_apps
            .iter()
            .any(|a| a.app_id == "org.qbittorrent.qBittorrent" && a.bypassed)
    );
    assert!(
        st.flatpak_apps
            .iter()
            .any(|a| a.app_id == "org.mozilla.firefox" && !a.bypassed)
    );

    let rm_fp = set_flatpak_vpn_bypass_with_env("org.qbittorrent.qBittorrent", false, &cfg, &env);
    assert!(rm_fp.success, "{}", rm_fp.message);
    assert!(!env.path_exists(&flatpak_slice_dropin_path(
        &home,
        "org.qbittorrent.qBittorrent"
    )));
    assert_eq!(
        inspect_vpn_state_with_env(&cfg, &env).bypassed_flatpak_count(),
        0
    );

    // 2. Native .desktop launcher bypass add (idempotent) + revert
    let desktop_path = home.join(".local/share/applications/rquickshare.desktop");
    env.write_file(
        &desktop_path,
        "[Desktop Entry]\nType=Application\nName=RQuickShare\nExec=/home/tester/.local/bin/r-quick-share %U\n",
        0o644,
    )
    .unwrap();

    let add_desk = set_desktop_vpn_bypass_with_env("rquickshare.desktop", true, &cfg, &env);
    assert!(add_desk.success, "{}", add_desk.message);
    let wrapped = env.read_file(&desktop_path).unwrap();
    assert!(wrapped.contains(
        "Exec=/home/tester/.local/bin/sin-warp /home/tester/.local/bin/r-quick-share %U"
    ));
    assert_eq!(
        inspect_vpn_state_with_env(&cfg, &env).bypassed_desktop_count(),
        1
    );

    // Idempotent second call should not double-prefix
    let add_desk2 = set_desktop_vpn_bypass_with_env("rquickshare.desktop", true, &cfg, &env);
    assert!(add_desk2.success);
    let wrapped2 = env.read_file(&desktop_path).unwrap();
    assert_eq!(wrapped, wrapped2);

    // Revert cleanly
    let rm_desk = set_desktop_vpn_bypass_with_env("rquickshare.desktop", false, &cfg, &env);
    assert!(rm_desk.success);
    let reverted = env.read_file(&desktop_path).unwrap();
    assert!(reverted.contains("Exec=/home/tester/.local/bin/r-quick-share %U"));
    assert!(!reverted.contains("sin-warp"));
    assert_eq!(
        inspect_vpn_state_with_env(&cfg, &env).bypassed_desktop_count(),
        0
    );

    // 3. Destination IPv4 / CIDR bypass add + nft render + remove
    let add_c1 = add_cidr_vpn_bypass_with_env("198.51.100.58", "Work Gateway", &cfg, false, &env);
    assert!(add_c1.success, "{}", add_c1.message);
    let add_c2 = add_cidr_vpn_bypass_with_env("203.0.113.0/24", "Game Server", &cfg, false, &env);
    assert!(add_c2.success, "{}", add_c2.message);

    assert!(env.path_exists(Path::new(VPN_CIDRS_CONF_PATH)));
    assert!(env.path_exists(Path::new(VPN_CIDRS_NFT_PATH)));
    assert!(env.path_exists(Path::new(VPN_CIDRS_SERVICE_PATH)));

    let st = inspect_vpn_state_with_env(&cfg, &env);
    assert_eq!(st.cidr_exceptions.len(), 2);
    assert_eq!(st.cidr_exceptions[0].cidr, "198.51.100.58/32");
    assert_eq!(st.cidr_exceptions[0].label, "Work Gateway");
    assert_eq!(st.cidr_exceptions[1].cidr, "203.0.113.0/24");

    let nft = render_cidr_nft_table(&st.cidr_exceptions).unwrap();
    assert!(nft.contains("table inet aegis_vpn_cidrs"));
    assert!(nft.contains("flush table inet aegis_vpn_cidrs"));
    assert!(nft.contains("flags interval"));
    assert!(nft.contains("auto-merge"));
    assert!(nft.contains("elements = { 198.51.100.58/32, 203.0.113.0/24 }"));
    assert!(nft.contains("ip daddr @bypass_cidrs meta mark set 0xca6c"));

    // Remove both -> nft & service files cleaned up
    assert!(remove_cidr_vpn_bypass_with_env("198.51.100.58", &cfg, false, &env).success);
    assert!(remove_cidr_vpn_bypass_with_env("203.0.113.0/24", &cfg, false, &env).success);
    assert!(!env.path_exists(Path::new(VPN_CIDRS_NFT_PATH)));
    assert!(!env.path_exists(Path::new(VPN_CIDRS_SERVICE_PATH)));
    assert_eq!(
        inspect_vpn_state_with_env(&cfg, &env).cidr_exceptions.len(),
        0
    );
}
