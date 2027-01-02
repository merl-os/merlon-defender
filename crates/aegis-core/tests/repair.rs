use aegis_core::AegisEngine;
use aegis_core::config::AegisConfig;
use aegis_core::env::{ChrootFsEnv, SystemEnv};
use aegis_core::model::CheckResult;
use aegis_core::repair::{self, RESTART, Repair};
use aegis_core::sys::CmdOutput;
use std::path::{Path, PathBuf};

fn system() -> (tempfile::TempDir, ChrootFsEnv) {
    let dir = tempfile::tempdir().unwrap();
    let env = ChrootFsEnv::new(dir.path().into(), true, Some("tester"));
    for (path, text) in [
        (
            "/etc/os-release",
            "ID=fedora\nVARIANT_ID=kinoite\nNAME=\"MerlOS\"\n",
        ),
        ("/run/ostree-booted", ""),
        ("/usr/bin/rpm-ostree", ""),
        ("/usr/bin/flatpak", ""),
        ("/usr/sbin/chronyd", ""),
    ] {
        env.write_file(Path::new(path), text, 0o755).unwrap();
    }
    (dir, env)
}

fn engine() -> AegisEngine {
    AegisEngine::new(AegisConfig::default())
}

#[test]
fn every_check_offers_what_can_be_done_about_it() {
    let (_dir, env) = system();
    let cfg = AegisConfig::default();
    let offered = |id: &str, detail: &str, env: &ChrootFsEnv| {
        repair::offered(&CheckResult::warn(id, "", detail, "", 1), &cfg, env)
    };
    let action = |repair: Repair| Some(repair.action());
    assert_eq!(
        offered("kernel-kargs", "Missing kargs: slab_nomerge", &env),
        action(Repair::KernelKargs)
    );
    let staged = "Staged for next boot (slab_nomerge) — pending reboot";
    assert_eq!(
        offered("kernel-kargs", staged, &env).as_deref(),
        Some(RESTART)
    );
    let mode = |mode| format!("SELinux is in `{mode}` mode (expected Enforcing)");
    assert_eq!(
        offered("selinux", &mode("Permissive"), &env),
        action(Repair::Selinux)
    );
    assert_eq!(offered("selinux", &mode("Disabled"), &env), None);
    let clock = "chronyd.service is not using NTS-authenticated time servers";
    assert_eq!(
        offered("chrony-nts", clock, &env),
        action(Repair::ChronyNts)
    );
    assert_eq!(
        offered("chrony-nts", "cannot reach any NTS time server", &env),
        None
    );
    env.write_file(Path::new("/usr/bin/firewall-cmd"), "", 0o755)
        .unwrap();
    assert_eq!(
        offered(
            "firewalld-zone",
            "Default zone is `FedoraWorkstation` (expected `drop`)",
            &env
        ),
        action(Repair::FirewalldZone)
    );
    assert_eq!(offered("nvidia-signing", "", &env), None);

    // What is changed in the settings of the board has no button, although they could be opened.
    env.write_file(Path::new("/sys/firmware/efi/fw_platform_size"), "64", 0o644)
        .unwrap();
    for check in ["secure-boot", "kernel-lockdown"] {
        assert_eq!(offered(check, "", &env), None);
    }

    let fine = CheckResult::ok("game-sandbox", "", "", 1);
    assert_eq!(repair::offered(&fine, &cfg, &env), None);
}

#[test]
fn parameters_that_would_not_be_added_are_not_offered() {
    let (_dir, env) = system();
    let cfg = AegisConfig {
        expected_kargs: vec!["other=1".into()],
        ..AegisConfig::default()
    };
    let check = CheckResult::warn("kernel-kargs", "", "Missing kargs: other=1", "", 1);
    assert_eq!(repair::offered(&check, &cfg, &env), None);
}

/// What the user cannot do as root, the tests cannot either.
fn is_root() -> bool {
    std::fs::metadata("/proc/self").is_ok_and(|m| std::os::unix::fs::MetadataExt::uid(&m) == 0)
}

#[test]
fn several_are_done_at_once_and_their_checks_are_right_afterwards() {
    if is_root() {
        return;
    }
    let (_dir, env) = system();
    let engine = engine();
    let checks = [
        Repair::SysctlHardening,
        Repair::CoredumpsDisabled,
        Repair::KernelKargs,
        Repair::AutoUpdates,
        Repair::ChronyNts,
        Repair::WebrtcGuards,
        Repair::GameSandbox,
        Repair::FlatpakBrowsers,
    ];
    let outcome = repair::run(&engine, &checks, true, &env);
    assert!(outcome.success, "{}", outcome.message);
    assert!(outcome.message.contains("Restart"));

    let snapshot = engine.inspect_with_env(&env);
    let pending: Vec<_> = snapshot
        .shields
        .iter()
        .flat_map(|shield| &shield.checks)
        .filter_map(|check| repair::offered(check, &engine.config, &env))
        .collect();
    for repair in [
        Repair::SysctlHardening,
        Repair::CoredumpsDisabled,
        Repair::WebrtcGuards,
        Repair::GameSandbox,
    ] {
        assert!(!pending.contains(&repair.action()), "{pending:?}");
    }
    let commands = env.recorded_commands();
    for expected in [
        "rpm-ostree kargs --append-if-missing=init_on_alloc=1 --append-if-missing=slab_nomerge",
        "systemctl enable --now rpm-ostreed-automatic.timer",
        "systemctl --user enable --now flatpak-auto-update.timer",
        "systemctl restart chronyd.service",
    ] {
        assert!(
            commands.iter().any(|line| line == expected),
            "{expected}: {commands:#?}"
        );
    }
    // There is no browser installed.
    assert!(!commands.iter().any(|line| line.contains("--nosocket")));
}

#[test]
fn what_somebody_wrote_is_kept() {
    let (_dir, env) = system();
    let policy = Path::new("/etc/firefox/policies/policies.json");
    let clock = Path::new("/etc/chrony.conf");
    env.write_file(policy, "{}", 0o644).unwrap();
    env.write_file(clock, "server time.example.org iburst nts\n", 0o644)
        .unwrap();
    let checks = [Repair::WebrtcGuards, Repair::ChronyNts];
    assert!(repair::run(&engine(), &checks, true, &env).success);
    assert_eq!(env.read_file(policy).unwrap(), "{}");
    assert!(env.read_file(clock).unwrap().contains("time.example.org"));
}

#[test]
fn the_name_of_an_action_says_what_it_does_and_nothing_else_is_run() {
    let (_dir, env) = system();
    let run = |id: &str| engine().execute_action_with_env(id, true, &env);
    assert!(run("repair-firmware-org.fwupd.hsi.Iommu").success);
    assert_eq!(
        env.recorded_commands().last().unwrap(),
        "fwupdmgr security-fix org.fwupd.hsi.Iommu"
    );
    let count = env.recorded_commands().len();
    for id in [
        "repair-nothing",
        "repair-firmware-",
        "repair-firmware---version",
        "repair-firmware-org.fwupd.hsi.",
        "repair-firmware-org.fwupd.hsi.a b",
    ] {
        assert!(!run(id).success, "{id}");
    }
    assert_eq!(env.recorded_commands().len(), count);
}

#[test]
fn one_that_fails_says_which_one() {
    let (_dir, env) = system();
    // There is no /etc/selinux/config to change.
    let outcome = repair::run(
        &engine(),
        &[Repair::Selinux, Repair::SysctlHardening],
        true,
        &env,
    );
    assert!(!outcome.success);
    assert!(outcome.message.contains("SELinux"));
    assert!(env.path_exists(Path::new("/etc/sysctl.d/99-aegis-hardening.conf")));
}

/// With Firefox from Flatpak, and what it can do.
struct WithFirefox(ChrootFsEnv, &'static str);

impl SystemEnv for WithFirefox {
    fn root(&self) -> &Path {
        self.0.root()
    }
    fn home_dir(&self) -> PathBuf {
        self.0.home_dir()
    }
    fn uid(&self) -> u32 {
        self.0.uid()
    }
    fn is_container_mode(&self) -> bool {
        true
    }
    fn env_var(&self, key: &str) -> Option<String> {
        self.0.env_var(key)
    }
    fn command_exists(&self, program: &str) -> bool {
        self.0.command_exists(program)
    }
    fn run_cmd(&self, program: &str, args: &[&str]) -> anyhow::Result<CmdOutput> {
        let mut out = self.0.run_cmd(program, args)?;
        if args.first() == Some(&"list") {
            out.stdout = "org.mozilla.firefox\norg.example.Editor\n".into();
        }
        if args.first() == Some(&"info") {
            out.stdout = self.1.into();
        }
        Ok(out)
    }
    fn run_cmd_with_stdin(&self, a: &str, b: &[&str], c: &str) -> anyhow::Result<CmdOutput> {
        self.0.run_cmd_with_stdin(a, b, c)
    }
    fn service_is_active(&self, unit: &str, user: bool) -> bool {
        self.0.service_is_active(unit, user)
    }
    fn http_request(&self, a: &str, b: &str, c: &str) -> anyhow::Result<(u16, String)> {
        self.0.http_request(a, b, c)
    }
}

#[test]
fn only_the_browsers_that_are_installed_lose_permissions() {
    let (_dir, env) = system();
    // With this it can already do little.
    let mut env = WithFirefox(
        env,
        "[Context]\nsockets=fallback-x11;wayland;x11;\nfilesystems=xdg-download;~/.mozilla;\n",
    );
    assert!(repair::run(&engine(), &[Repair::FlatpakBrowsers], true, &env).success);
    let commands = env.0.recorded_commands();
    assert!(!commands.iter().any(|line| line.contains("override")));

    env.1 = "[Context]\nsockets=x11;\nfilesystems=/home;host:ro;\n";
    assert!(repair::run(&engine(), &[Repair::FlatpakBrowsers], true, &env).success);
    let commands = env.0.recorded_commands();
    let changes: Vec<_> = commands
        .iter()
        .filter(|line| line.contains("--nosocket=x11"))
        .collect();
    assert_eq!(changes.len(), 1);
    assert!(changes[0].contains("--nofilesystem=/home --nofilesystem=host "));
    assert!(changes[0].ends_with(" org.mozilla.firefox"));
}
