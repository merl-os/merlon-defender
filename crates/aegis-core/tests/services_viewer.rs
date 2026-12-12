use aegis_core::env::SystemEnv;
use aegis_core::services::{
    ServiceAction, ServiceScope, collect_services_with_env, control_service_with_env,
    validate_service_unit,
};
use aegis_core::sys::CmdOutput;
use anyhow::Result;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

struct MockSystemdEnv {
    recorded: Mutex<Vec<(String, Vec<String>, bool)>>,
}

impl MockSystemdEnv {
    fn new() -> Self {
        Self {
            recorded: Mutex::new(Vec::new()),
        }
    }
}

fn ok(stdout: impl Into<String>) -> Result<CmdOutput> {
    Ok(CmdOutput {
        success: true,
        code: 0,
        stdout: stdout.into(),
        stderr: String::new(),
    })
}

impl SystemEnv for MockSystemdEnv {
    fn root(&self) -> &Path {
        Path::new("/")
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

    fn command_exists(&self, program: &str) -> bool {
        program == "systemctl"
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput> {
        self.recorded.lock().unwrap().push((
            program.to_string(),
            args.iter().map(|s| s.to_string()).collect(),
            false,
        ));

        let is_user = args.first().copied() == Some("--user");
        let cmd = if is_user {
            args.get(1).copied().unwrap_or("")
        } else {
            args.first().copied().unwrap_or("")
        };

        match (is_user, cmd) {
            (false, "list-unit-files") => ok("blocky.service generated -\n\
                 opensnitch.service enabled enabled\n\
                 smb.service disabled disabled\n\
                 nmb.service masked disabled\n\
                 wg-quick@.service disabled disabled\n\
                 broken.service enabled enabled\n"),
            (false, "list-units") => ok(
                "blocky.service loaded active running Blocky DNS Proxy & Ad-Blocker\n\
                 opensnitch.service loaded active running OpenSnitch Application Firewall\n\
                 wg-quick@warp.service loaded active exited WireGuard via wg-quick(8) for warp\n\
                 broken.service loaded failed failed Broken Demo Service\n\
                 ghost.service not-found inactive dead ghost.service\n",
            ),
            (true, "list-unit-files") => ok("vault-autolockd.service enabled enabled\n\
                 aegis-watchd.service enabled enabled\n"),
            (true, "list-units") => ok(
                "vault-autolockd.service loaded active running Plasma Vault Auto-Lock Monitor\n\
                 aegis-watchd.service loaded active running Aegis Distro Watchdog\n\
                 app-org.kde.konsole@c9bbaafad44d4848ae52ecf840531a4d.service loaded active running Konsole\n\
                 app-opensnitch_ui@autostart.service loaded active running OpenSnitch UI\n",
            ),
            _ => ok(""),
        }
    }

    fn run_privileged(
        &self,
        program: &str,
        args: &[&str],
        prefer_pkexec: bool,
    ) -> Result<CmdOutput> {
        self.recorded.lock().unwrap().push((
            program.to_string(),
            args.iter().map(|s| s.to_string()).collect(),
            prefer_pkexec,
        ));
        ok("")
    }

    fn service_is_active(&self, _unit: &str, _user: bool) -> bool {
        true
    }

    fn http_request(&self, _addr: &str, _method: &str, _path: &str) -> Result<(u16, String)> {
        Ok((200, String::new()))
    }
}

#[test]
fn validate_service_unit_rejects_bad_names() {
    assert!(validate_service_unit("smb.service").is_ok());
    assert!(validate_service_unit("wg-quick@warp.service").is_ok());
    assert!(validate_service_unit("app-opensnitch_ui@autostart.service").is_ok());
    assert!(validate_service_unit("not-a-service").is_err());
    assert!(validate_service_unit("../evil.service").is_err());
    assert!(validate_service_unit("smb.service; rm -rf /").is_err());
}

#[test]
fn collect_services_merges_system_user_boot_and_filters_noise() {
    let env = MockSystemdEnv::new();
    let report = collect_services_with_env(&env);

    // Filtered out: ghost.service (not-found), wg-quick@.service (template), app-org.kde.konsole@<uuid>.service (ephemeral GUI window)
    assert!(!report.services.iter().any(|s| s.unit == "ghost.service"));
    assert!(
        !report
            .services
            .iter()
            .any(|s| s.unit == "wg-quick@.service")
    );
    assert!(!report.services.iter().any(|s| s.unit.contains("konsole@")));

    // Kept: autostart user app + system & user daemons + disabled/masked services
    assert!(
        report
            .services
            .iter()
            .any(|s| s.unit == "app-opensnitch_ui@autostart.service")
    );
    assert!(
        report
            .services
            .iter()
            .any(|s| s.unit == "smb.service" && s.unit_file_state == "disabled")
    );
    assert!(
        report
            .services
            .iter()
            .any(|s| s.unit == "nmb.service" && s.unit_file_state == "masked")
    );

    // Failed service sorts first
    assert_eq!(report.services[0].unit, "broken.service");
    assert_eq!(report.summary.failed_count, 1);

    // Blocky Quadlet (generated + active) counts as starts_on_boot & security service
    let blocky = report
        .services
        .iter()
        .find(|s| s.unit == "blocky.service")
        .unwrap();
    assert!(blocky.starts_on_boot);
    assert!(blocky.is_security_service);
    assert_eq!(blocky.scope, ServiceScope::System);

    // User services have Scope::User
    let vaultd = report
        .services
        .iter()
        .find(|s| s.unit == "vault-autolockd.service")
        .unwrap();
    assert_eq!(vaultd.scope, ServiceScope::User);
    assert!(vaultd.starts_on_boot);
    assert!(vaultd.is_security_service);
}

#[test]
fn control_service_uses_privileged_for_system_and_user_for_session() {
    let env = MockSystemdEnv::new();

    let sys_res = control_service_with_env(
        "smb.service",
        ServiceScope::System,
        ServiceAction::EnableNow,
        true,
        &env,
    );
    assert!(sys_res.success);

    let usr_res = control_service_with_env(
        "vault-autolockd.service",
        ServiceScope::User,
        ServiceAction::Restart,
        true,
        &env,
    );
    assert!(usr_res.success);

    let log = env.recorded.lock().unwrap();
    assert_eq!(log[0].0, "systemctl");
    assert_eq!(log[0].1, vec!["enable", "--now", "smb.service"]);
    assert!(
        log[0].2,
        "system service should invoke privileged polkit/sudo"
    );

    assert_eq!(log[1].0, "systemctl");
    assert_eq!(
        log[1].1,
        vec!["--user", "restart", "vault-autolockd.service"]
    );
    assert!(!log[1].2, "user service must not request root");
}
