#[path = "distro_from_scratch/boot.rs"]
mod boot;
#[path = "distro_from_scratch/commands.rs"]
mod commands;
#[path = "distro_from_scratch/environment.rs"]
mod environment;
#[path = "distro_from_scratch/firewall.rs"]
mod firewall;
#[path = "distro_from_scratch/network.rs"]
mod network;
#[path = "distro_from_scratch/services.rs"]
mod services;
#[path = "distro_from_scratch/setup.rs"]
mod setup;
#[path = "distro_from_scratch/utilities.rs"]
mod utilities;
use aegis_core::AegisEngine;
use aegis_core::config::AegisConfig;
use aegis_core::env::SystemEnv;
use aegis_core::model::{DistroKind, InboundFirewall, MacSystem, Severity, SystemSnapshot};
use aegis_core::provisioner::{AegisProvisioner, ProvisionOptions};
use aegis_core::shields::firewalls::check_opensnitch_warp_exclusion;
use aegis_core::sys::CmdOutput;
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

static SIM_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
struct FirewalldState {
    default_zone_perm: String,
    default_zone_run: String,
    sources_perm: BTreeMap<String, BTreeSet<String>>,
    sources_run: BTreeMap<String, BTreeSet<String>>,
    ifaces_perm: BTreeMap<String, BTreeSet<String>>,
    ifaces_run: BTreeMap<String, BTreeSet<String>>,
    ports_perm: BTreeMap<String, BTreeSet<String>>,
    ports_run: BTreeMap<String, BTreeSet<String>>,
    rich_perm: BTreeMap<String, BTreeSet<String>>,
    rich_run: BTreeMap<String, BTreeSet<String>>,
}

impl Default for FirewalldState {
    fn default() -> Self {
        let mut ifaces = BTreeMap::new();
        let mut pub_if = BTreeSet::new();
        pub_if.insert("enp7s0".into());
        ifaces.insert("public".into(), pub_if);

        Self {
            default_zone_perm: "public".into(),
            default_zone_run: "public".into(),
            sources_perm: BTreeMap::new(),
            sources_run: BTreeMap::new(),
            ifaces_perm: ifaces.clone(),
            ifaces_run: ifaces,
            ports_perm: BTreeMap::new(),
            ports_run: BTreeMap::new(),
            rich_perm: BTreeMap::new(),
            rich_run: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct SimState {
    available_cmds: HashSet<String>,
    active_sys_units: HashSet<String>,
    enabled_sys_units: HashSet<String>,
    active_user_units: HashSet<String>,
    enabled_user_units: HashSet<String>,
    layered_ostree_packages: BTreeSet<String>,
    installed_packages: BTreeSet<String>,
    staged_kargs: Vec<String>,
    booted_kargs: Vec<String>,
    firewalld: FirewalldState,
    ufw_enabled: bool,
    ufw_default_in: String,
    ufw_default_out: String,
    ufw_rules: Vec<String>,
    nft_ruleset_loaded: bool,
    reverted_ifaces: HashSet<String>,
    warp_bypass_up: bool,
    flatpak_apps: BTreeSet<String>,
    flatpak_runtimes: BTreeSet<String>,
    flatpak_overrides: BTreeMap<String, Vec<String>>,
    has_nvidia_gpu: bool,
    pending_reboot: bool,
    command_log: Vec<String>,
}

struct SimLinuxEnv {
    root_dir: PathBuf,
    distro: DistroKind,
    user: String,
    home: PathBuf,
    uid: u32,
    state: Mutex<SimState>,
}

impl Drop for SimLinuxEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root_dir);
    }
}

impl SimLinuxEnv {
    fn command_log(&self) -> Vec<String> {
        self.state.lock().unwrap().command_log.clone()
    }
}

fn default_test_config() -> AegisConfig {
    AegisConfig {
        blocky_api_addr: "127.0.0.1:4000".into(),
        blocky_dns_server: "127.0.0.1:5354".into(),
        warp_interface: "warp".into(),
        warp_endpoint_ip: "162.159.192.1".into(),
        warp_endpoint_port: 2408,
        bypass_slice: "vpnbypass.slice".into(),
        expected_firewall_zone: "drop".into(),
        expected_trusted_sources: vec!["10.88.0.0/16".into()],
        expected_opensnitch_default: "deny".into(),
        hardened_browser_flatpaks: vec![
            "org.mozilla.firefox".into(),
            "org.chromium.Chromium".into(),
        ],
        hardened_app_flatpaks: Vec::new(),
        expected_kargs: vec!["init_on_alloc=1".into(), "slab_nomerge".into()],
        ..Default::default()
    }
}

fn test_opts() -> ProvisionOptions {
    ProvisionOptions {
        dry_run: false,
        container_mode: false,
        skip_packages: false,
        target_user: "alberto".into(),
    }
}

fn describe_non_ok(snap: &SystemSnapshot) -> String {
    let mut lines = Vec::new();
    for s in &snap.shields {
        for c in &s.checks {
            if !matches!(c.status, Severity::Ok | Severity::NotApplicable) {
                lines.push(format!(
                    "[{}/{:?}] {}: {} — {:?}",
                    s.id, c.status, c.id, c.title, c.detail
                ));
            }
        }
    }
    lines.join("\n")
}

fn assert_all_ok(snap: &SystemSnapshot, log: &[String], context: &str) {
    let failures = describe_non_ok(snap);
    assert!(
        failures.is_empty(),
        "{context}: expected all checks Ok/NotApplicable, got score {:?}:\n{failures}\n--- command log tail ---\n{}",
        snap.overall_score,
        log.iter()
            .rev()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert_eq!(
        snap.overall_score,
        Some(100),
        "{context}: expected 100/100 score, got {:?}",
        snap.overall_score
    );
}

#[test]
fn bootstrap_fedora_kinoite_from_zero_to_100() {
    let sim = SimLinuxEnv::new(DistroKind::FedoraKinoite);
    let cfg = default_test_config();
    let opts = test_opts();

    let pre = AegisEngine::new(cfg.clone()).inspect_with_env(&sim);
    assert_eq!(pre.platform.distro_kind, DistroKind::FedoraKinoite);
    assert_eq!(pre.platform.inbound_firewall, InboundFirewall::Firewalld);
    assert_eq!(pre.platform.mac_system, MacSystem::Selinux);
    assert!(pre.platform.is_ostree);
    assert!(!pre.platform.is_bootc);
    assert!(
        pre.overall_score.is_some_and(|score| score < 60),
        "fresh unhardened Kinoite should score <60, got {:?}",
        pre.overall_score
    );

    let report = AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("Kinoite bootstrap");
    assert_eq!(report.distro, DistroKind::FedoraKinoite);
    assert_eq!(report.steps_executed.len(), 9);

    // Assert production-exact generated files
    let quadlet = sim
        .read_file(Path::new("/etc/containers/systemd/blocky.container"))
        .expect("blocky.container");
    assert!(
        quadlet.contains(":ro,Z"),
        "SELinux Fedora needs :ro,Z in blocky.container"
    );

    let blocky_yml = sim
        .read_file(Path::new("/etc/blocky/config.yml"))
        .expect("config.yml");
    assert!(blocky_yml.contains("connectIPVersion: v4"));
    assert!(blocky_yml.contains("wildcard/pro.plus-onlydomains.txt"));
    assert!(blocky_yml.contains("wildcard/tif-onlydomains.txt"));

    let nm_dns = sim
        .read_file(Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf"))
        .expect("10-blocky-dns.conf");
    assert!(nm_dns.contains("dns=none"));
    assert!(nm_dns.contains("systemd-resolved=false"));

    let sys_fw = sim
        .read_file(Path::new("/etc/opensnitchd/system-fw.json"))
        .expect("system-fw.json");
    assert!(check_opensnitch_warp_exclusion(
        &sys_fw,
        "162.159.192.1",
        "2408"
    ));

    let qbt_quadlet = sim
        .read_file(
            &sim.home_dir()
                .join(".config/containers/systemd/qbittorrent.container"),
        )
        .expect("qbittorrent.container");
    assert!(qbt_quadlet.contains("UserNS=keep-id"));
    assert!(qbt_quadlet.contains("ReadOnly=true"));
    assert!(qbt_quadlet.contains("DropCapability=ALL"));
    assert!(qbt_quadlet.contains("NoNewPrivileges=true"));
    assert!(qbt_quadlet.contains("Slice=vpnbypass.slice"));
    assert!(qbt_quadlet.contains("PublishPort=127.0.0.1:8080:8080/tcp"));

    let juego = sim
        .read_file(&sim.home_dir().join(".local/bin/juego-aislado"))
        .expect("juego-aislado");
    assert!(juego.contains("bwrap"));
    assert!(juego.contains("WAYLAND_DISPLAY") || juego.contains("wayland"));

    sim.simulate_reboot();

    let post = AegisEngine::new(cfg.clone()).inspect_with_env(&sim);
    assert_all_ok(&post, &sim.command_log(), "Fedora Kinoite post-reboot");

    // Second run: file-managed steps must report changed == false (idempotency)
    let second = AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("Kinoite second run");
    for id in [
        "blocky",
        "chrony-nts",
        "warp",
        "opensnitch",
        "isolation-vaults",
    ] {
        let step = second
            .steps_executed
            .iter()
            .find(|s| s.id == id)
            .unwrap_or_else(|| panic!("missing step {id}"));
        assert!(
            !step.changed,
            "second bootstrap run step `{id}` should have changed=false"
        );
    }

    // Rollback cleans generated files and restores pre-NTS chrony backup
    let rb = AegisProvisioner::rollback(&cfg, &sim, &opts).expect("rollback");
    assert!(rb.steps_executed[0].changed);
    assert!(!sim.path_exists(Path::new("/etc/blocky/config.yml")));
    assert!(!sim.path_exists(Path::new("/etc/opensnitchd/system-fw.json")));
    assert!(
        !sim.path_exists(
            &sim.home_dir()
                .join(".config/containers/systemd/qbittorrent.container")
        )
    );
    let chrony_restored = sim
        .read_file(Path::new("/etc/chrony.conf"))
        .expect("restored chrony.conf");
    assert!(chrony_restored.contains("fedora.pool.ntp.org"));
}

#[test]
fn bootstrap_fedora_workstation_from_zero_to_100() {
    let sim = SimLinuxEnv::new(DistroKind::FedoraWorkstation);
    let cfg = default_test_config();
    let opts = test_opts();

    let pre = AegisEngine::new(cfg.clone()).inspect_with_env(&sim);
    assert_eq!(pre.platform.distro_kind, DistroKind::FedoraWorkstation);
    assert_eq!(pre.platform.inbound_firewall, InboundFirewall::Firewalld);
    assert_eq!(pre.platform.mac_system, MacSystem::Selinux);
    assert!(!pre.platform.is_ostree);

    AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("Fedora Workstation bootstrap");
    assert!(
        sim.command_log()
            .iter()
            .any(|c| c.starts_with("dnf5 install") || c.starts_with("dnf install"))
    );
    let quadlet = sim
        .read_file(Path::new("/etc/containers/systemd/blocky.container"))
        .expect("blocky.container");
    assert!(quadlet.contains(":ro,Z"));

    sim.simulate_reboot();
    let post = AegisEngine::new(cfg).inspect_with_env(&sim);
    assert_all_ok(&post, &sim.command_log(), "Fedora Workstation post-reboot");
}

#[test]
fn bootstrap_ubuntu_from_zero_to_100() {
    let sim = SimLinuxEnv::new(DistroKind::Ubuntu);
    let cfg = default_test_config();
    let opts = test_opts();

    let pre = AegisEngine::new(cfg.clone()).inspect_with_env(&sim);
    assert_eq!(pre.platform.distro_kind, DistroKind::Ubuntu);
    assert_eq!(pre.platform.inbound_firewall, InboundFirewall::Ufw);
    assert_eq!(pre.platform.mac_system, MacSystem::AppArmor);

    AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("Ubuntu bootstrap");

    let quadlet = sim
        .read_file(Path::new("/etc/containers/systemd/blocky.container"))
        .expect("blocky.container");
    assert!(
        !quadlet.contains(":ro,Z"),
        "Ubuntu AppArmor must NOT emit SELinux :ro,Z label"
    );
    assert!(quadlet.contains(":ro\n") || quadlet.contains(":ro "));

    let chrony = sim
        .read_file(Path::new("/etc/chrony/chrony.conf"))
        .expect("/etc/chrony/chrony.conf");
    assert!(chrony.contains("nts"));
    assert!(sim.path_exists(Path::new("/etc/apt/apt.conf.d/20auto-upgrades")));
    assert!(sim.path_exists(Path::new("/etc/default/grub.d/99-aegis-hardening.cfg")));

    sim.simulate_reboot();
    let post = AegisEngine::new(cfg).inspect_with_env(&sim);
    assert_all_ok(&post, &sim.command_log(), "Ubuntu post-reboot");
}

#[test]
fn bootstrap_cachyos_from_zero_to_100() {
    let sim = SimLinuxEnv::new(DistroKind::CachyOs);
    let cfg = default_test_config();
    let opts = test_opts();

    let pre = AegisEngine::new(cfg.clone()).inspect_with_env(&sim);
    assert_eq!(pre.platform.distro_kind, DistroKind::CachyOs);
    assert_eq!(pre.platform.inbound_firewall, InboundFirewall::Ufw);

    AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("CachyOS bootstrap");
    assert!(sim.command_log().iter().any(|c| c.starts_with("pacman -S")));

    let sdboot = sim
        .read_file(Path::new("/etc/sdboot-manage.conf"))
        .expect("sdboot-manage.conf");
    assert!(sdboot.contains("init_on_alloc=1"));
    assert!(sdboot.contains("slab_nomerge"));

    sim.simulate_reboot();
    let post = AegisEngine::new(cfg).inspect_with_env(&sim);
    assert_all_ok(&post, &sim.command_log(), "CachyOS post-reboot");
}

#[test]
fn bootstrap_bluefin_dakota_from_zero_to_100() {
    let sim = SimLinuxEnv::new(DistroKind::Bluefin);
    let cfg = default_test_config();
    let opts = test_opts();

    let pre = AegisEngine::new(cfg.clone()).inspect_with_env(&sim);
    assert_eq!(pre.platform.distro_kind, DistroKind::Bluefin);
    assert!(pre.platform.is_bootc);
    assert!(!pre.platform.is_ostree);
    assert_eq!(pre.platform.inbound_firewall, InboundFirewall::Nftables);

    AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("Bluefin Dakota bootstrap");

    let log = sim.command_log();
    assert!(
        !log.iter()
            .any(|c| c.starts_with("rpm-ostree") || c.starts_with("dnf")),
        "Bluefin Dakota must NEVER invoke rpm-ostree or dnf; log: {log:?}"
    );
    assert!(sim.path_exists(Path::new("/etc/aegis/bootc/Containerfile.aegis")));
    assert!(sim.path_exists(Path::new("/etc/aegis/bootc/10-aegis-kargs.toml")));
    assert!(sim.path_exists(Path::new("/etc/kernel/cmdline.d/10-aegis-hardening.conf")));
    assert!(sim.path_exists(Path::new("/etc/nftables.d/aegis-inbound.nft")));

    // Bootc custom image rebuild + reboot brings opensnitchd, nftables, and kargs live
    sim.simulate_reboot();
    let post = AegisEngine::new(cfg).inspect_with_env(&sim);
    assert_eq!(post.overall_status, Severity::Unknown);
    assert_eq!(post.coverage.unknown, 1);
    assert_eq!(post.coverage.evaluated + 1, post.coverage.applicable());
    assert!(
        post.shields
            .iter()
            .flat_map(|s| &s.checks)
            .any(|c| c.id == "selinux" && c.status == Severity::Unknown)
    );

    // Repeat the same audit with SELinux reporting available.
    sim.state
        .lock()
        .unwrap()
        .available_cmds
        .insert("getenforce".into());
    let complete = AegisEngine::new(default_test_config()).inspect_with_env(&sim);
    assert_all_ok(&complete, &sim.command_log(), "Bluefin Dakota post-reboot");
    assert_eq!(complete.coverage.evaluated, complete.coverage.applicable());
}

#[test]
fn regression_opensnitch_deny_without_warp_exclusion_breaks_tunnel() {
    let sim = SimLinuxEnv::new(DistroKind::FedoraKinoite);
    let cfg = default_test_config();
    let opts = test_opts();

    AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("bootstrap");
    sim.simulate_reboot();

    // Remove the outer-UDP exclusion while DefaultAction remains "deny"
    sim.write_file(
        Path::new("/etc/opensnitchd/system-fw.json"),
        r#"{"Enabled":true,"Chains":[]}"#,
        0o644,
    )
    .unwrap();

    let wg_out = sim.run_cmd("wg", &["show", "warp"]).expect("wg command");
    assert!(
        !wg_out.success,
        "WARP WireGuard handshake MUST fail when OpenSnitch is in deny mode without 162.159.192.1:2408 exclusion"
    );

    let snap = AegisEngine::new(cfg).inspect_with_env(&sim);
    let fw_shield = snap.shields.iter().find(|s| s.id == "firewalls").unwrap();
    let excl_check = fw_shield
        .checks
        .iter()
        .find(|c| c.id == "opensnitch-warp-excl")
        .unwrap();
    assert_eq!(excl_check.status, Severity::Critical);
}

#[test]
fn regression_firewalld_reload_without_permanent_trusted_breaks_blocky() {
    let sim = SimLinuxEnv::new(DistroKind::FedoraKinoite);
    let cfg = default_test_config();
    let opts = test_opts();

    AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("bootstrap");
    sim.simulate_reboot();

    // Simulate non-permanent trusted source mistake: wipe permanent trusted source,
    // leave only runtime trusted source, then trigger firewall-cmd --reload.
    sim.run_privileged(
        "firewall-cmd",
        &[
            "--permanent",
            "--zone=trusted",
            "--remove-source=10.88.0.0/16",
        ],
        false,
    )
    .unwrap();
    sim.run_privileged(
        "firewall-cmd",
        &["--zone=trusted", "--add-source=10.88.0.0/16"],
        false,
    )
    .unwrap();

    let dig_before = sim
        .run_cmd("dig", &["+short", "@127.0.0.1", "-p", "5354", "quad9.net"])
        .unwrap();
    assert!(dig_before.success);

    sim.run_privileged("firewall-cmd", &["--reload"], false)
        .unwrap();

    let dig_after = sim
        .run_cmd("dig", &["+short", "@127.0.0.1", "-p", "5354", "quad9.net"])
        .unwrap();
    assert!(
        !dig_after.success,
        "Blocky DNS must break after firewall-cmd --reload if 10.88.0.0/16 was not added with --permanent"
    );

    let snap = AegisEngine::new(cfg).inspect_with_env(&sim);
    let fw_shield = snap.shields.iter().find(|s| s.id == "firewalls").unwrap();
    assert!(
        fw_shield
            .checks
            .iter()
            .any(|c| matches!(c.status, Severity::Warn | Severity::Critical)),
        "firewalls shield must detect missing trusted Podman subnet after reload"
    );
}

#[test]
fn regression_missing_nm_systemd_resolved_false_leaks_isp_dns() {
    let sim = SimLinuxEnv::new(DistroKind::FedoraKinoite);
    let cfg = default_test_config();
    let opts = test_opts();

    AegisProvisioner::bootstrap(&cfg, &sim, &opts).expect("bootstrap");
    sim.simulate_reboot();

    // Break NetworkManager config: write dns=none WITHOUT systemd-resolved=false
    sim.write_file(
        Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf"),
        "[main]\ndns=none\n",
        0o644,
    )
    .unwrap();

    let resolv = sim.run_cmd("resolvectl", &["status"]).unwrap();
    assert!(
        resolv.stdout.contains("192.168.1.1"),
        "expected leaked ISP DNS in resolvectl status, got:\n{}",
        resolv.stdout
    );

    let snap = AegisEngine::new(cfg).inspect_with_env(&sim);
    let dns_shield = snap.shields.iter().find(|s| s.id == "network-dns").unwrap();
    let leak_check = dns_shield
        .checks
        .iter()
        .find(|c| c.id == "dns-leaks")
        .unwrap();
    assert!(
        matches!(leak_check.status, Severity::Warn | Severity::Critical),
        "expected dns-leaks check to warn/critical when systemd-resolved=false is missing"
    );
}

#[test]
fn scoped_audit_only_scores_the_selected_shield() {
    let sim = SimLinuxEnv::new(DistroKind::FedoraKinoite);
    let engine = AegisEngine::new(default_test_config());
    let snap = engine.inspect_shield_with_env("network-dns", &sim).unwrap();
    assert_eq!(snap.shields.len(), 1);
    let shield = &snap.shields[0];
    assert_eq!(shield.id, "network-dns");
    assert_eq!(snap.overall_status, shield.status);
    assert_eq!(snap.overall_score, shield.score);
    assert_eq!(
        snap.coverage.applicable() + snap.coverage.not_applicable,
        shield.checks.len()
    );
    assert!(
        !sim.command_log()
            .iter()
            .any(|cmd| cmd.starts_with("getenforce"))
    );
    let markdown = aegis_core::report::to_markdown(&snap, None);
    assert!(markdown.contains(&shield.name));
    assert!(!markdown.contains("## Firewalls"));
}

#[test]
fn unknown_shield_does_not_run_an_audit() {
    let sim = SimLinuxEnv::new(DistroKind::Ubuntu);
    let engine = AegisEngine::new(default_test_config());
    let before = sim.command_log();
    assert!(engine.inspect_shield_with_env("unknown", &sim).is_none());
    assert_eq!(sim.command_log(), before);
}
