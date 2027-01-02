//! Privileged operations. Only the operation name goes in argv. The privileged
//! process independently parses and validates the data and rebuilds the plan.
mod network;
mod platform;
mod transaction;
use crate::{
    config::AegisConfig,
    dns_config::{DnsChange, DnsSettings, pause},
    edr::browser::Shield,
    env::{RealEnv, SystemEnv},
    opensnitch_config::{OpenSnitchSettings, RuleChange},
    services::{ServiceAction, validate_service_unit},
    setup::VpnChange,
    sys::{self, CmdOutput},
    vpn_config::VpnCidrException,
};
use crate::{
    l10n::{mark, tr},
    trf,
};
use anyhow::{Context, Result, bail, ensure};
pub(crate) use network::{close_filter_api, dns as apply_dns, switch_firewall};
pub(crate) use platform::{harden_kernel, set_mac_randomization, turn_off_dumps};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
pub(crate) use transaction::Plan;

const HELPER: &str = "/usr/libexec/aegis-admin";
const POLICY: &str = "/usr/share/polkit-1/actions/io.github.catunlock.aegis.policy";
/// `/run` belongs to root, so what is in it is of whoever root says.
const LOCK: &str = "/run/aegis-admin.lock";
const LIMIT: usize = 256 * 1024;

macro_rules! operations {
    ($($kind:ident $( { $($arg:ident : $ty:ty),+ } )? => $key:literal, $description:expr;)+) => {
        #[derive(Serialize,Deserialize)]
        #[serde(tag="operation",deny_unknown_fields)]
        pub(crate) enum Request {
            $(#[serde(rename=$key)] $kind $( { $($arg:$ty),+ } )?,)+
        }
        impl Request {
            fn key(&self)-> &'static str {
                match self {$(Self::$kind {..} => $key,)+}
            }
        }
        const OPERATIONS: &[(&str,&str)] = &[$(($key,$description),)+];
    }
}
operations! {
    Dns { change:DnsChange, dns:String, api:String } => "dns", mark("Change the DNS configuration or pause its filter");
    OpenSnitch { settings:OpenSnitchSettings } => "opensnitch", mark("Change the configuration of the OpenSnitch firewall");
    DeleteRule { filename:String } => "delete-rule", mark("Delete an OpenSnitch rule");
    Rule { change:RuleChange } => "rule", mark("Change the rules of the OpenSnitch firewall");
    Cidr { entries:Vec<VpnCidrException>, interface:String } => "vpn-cidr", mark("Change the networks that skip the VPN and apply the nftables rules");
    Sysctl => "sysctl", mark("Apply the kernel protection parameters");
    MacOn => "mac-on", mark("Turn on MAC address randomization in NetworkManager");
    MacOff => "mac-off", mark("Turn off MAC address randomization in NetworkManager");
    Coredumps => "coredumps", mark("Stop saving the memory of the programs that crash");
    Harden => "harden", mark("Apply the kernel protections and MAC address randomization");
    Unharden => "unharden", mark("Remove the kernel and NetworkManager protections");
    Lsm => "lsm", mark("Turn on BPF LSM and Landlock for the next boot");
    AuditOn => "audit-on", mark("Install the Security audit rules and turn on auditd");
    AuditOff => "audit-off", mark("Remove the Security audit rules");
    Tetragon { enforce:bool, block:Option<String>, token:String } => "tetragon", mark("Set up Tetragon, process blocking and the event bridge");
    Setup { dns:Option<DnsSettings>, vpn:Option<VpnChange>, firewall:Option<bool>, audit:bool, sensor:Option<String> } => "setup", mark("Set up the protections that you have chosen: DNS, VPN, firewall and sensors");
    Repair { checks:Vec<crate::repair::Repair> } => "repair", mark("Fix what the checks of the computer have found");
    Toggle { feature:crate::toggles::Feature, enable:bool } => "toggle", mark("Turn a system security feature on or off");
    Service { action:ServiceAction, unit:String } => "service", mark("Start or stop a service of the system, or change whether it starts with the computer");
    BrowserShield { before:Shield, after:Shield } => "browser-shield", mark("Change which programs can read the passwords that the browsers keep");
    Bootstrap { skip_packages:bool } => "bootstrap", mark("Provision the system with packages, network, firewall, services and boot settings");
}

/// Shown by Polkit before the description of the operation.
const REQUEST: &str = mark("Security asks for authorization for this operation.");

/// Operations whose authorization lasts a few minutes, for the process that obtained it.
/// They belong to settings that the user unlocks once and then changes one by one.
const RETAINED: &[&str] = &["dns"];

pub fn action_id(operation: &str) -> String {
    format!("io.github.catunlock.aegis.{operation}")
}

/// An element of the policy in English and in the other languages, which Polkit chooses from.
fn texts(
    languages: &[(&str, impl Fn(&str) -> String)],
    element: &str,
    build: impl Fn(&dyn Fn(&str) -> String) -> String,
) -> String {
    let mut xml = format!("    <{element}>{}</{element}>\n", build(&str::to_owned));
    for (code, translate) in languages {
        let text = build(translate);
        xml.push_str(&format!(
            "    <{element} xml:lang=\"{code}\">{text}</{element}>\n"
        ));
    }
    xml
}

/// The policy does not depend on the language of whoever writes it: the installed file is
/// compared with this one.
pub fn policy_xml() -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<policyconfig>\n  <vendor>Aegis</vendor>\n",
    );
    let languages: Vec<_> = crate::l10n::translations().collect();
    for (key, description) in OPERATIONS {
        let id = action_id(key);
        let active = if RETAINED.contains(key) {
            "auth_admin_keep"
        } else {
            "auth_admin"
        };
        let descriptions = texts(&languages, "description", |tr| tr(description));
        let messages = texts(&languages, "message", |tr| {
            format!("{} {}.", tr(REQUEST), tr(description))
        });
        xml.push_str(&format!(
            r#"  <action id="{id}">
{descriptions}{messages}    <defaults>
      <allow_any>no</allow_any>
      <allow_inactive>no</allow_inactive>
      <allow_active>{active}</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">{HELPER}</annotate>
    <annotate key="org.freedesktop.policykit.exec.argv1">{key}</annotate>
  </action>
"#
        ));
    }
    xml.push_str("</policyconfig>\n");
    xml
}

pub(crate) struct Caller {
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub name: String,
}

impl Caller {
    pub(crate) fn lookup(env: &dyn SystemEnv, uid: Option<u32>) -> Result<Self> {
        let uid = uid.filter(|n| *n != 0).context(tr(
            "The identity of the user who asked for the change is missing",
        ))?;
        let out = env.run_cmd("/usr/bin/getent", &["passwd", &uid.to_string()])?;
        ensure!(
            out.success && out.stdout.lines().count() == 1,
            tr("User not available")
        );
        let fields: Vec<_> = out.stdout.trim_end().split(':').collect();
        ensure!(
            fields.len() == 7 && fields[2].parse::<u32>()? == uid,
            tr("Wrong user identity")
        );
        let home = PathBuf::from(fields[5]);
        ensure!(
            home.is_absolute()
                && home.parent().is_some()
                && fields[5]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
                && !fields[5].contains(".."),
            tr("Invalid home directory")
        );
        Ok(Self {
            uid,
            gid: fields[3].parse()?,
            home: env.real_path(&home),
            name: fields[0].into(),
        })
    }
}

/// Why the desktop cannot request system changes: a missing or outdated administration package.
pub fn unavailable_reason() -> Option<String> {
    preflight(true).err().map(|e| e.to_string())
}

/// Whether one of the systems that are installed beside this one already has this policy.
fn in_some_deployment(systems: &Path, policy: &str) -> bool {
    let inside = |dir: &Path| std::fs::read_dir(dir).into_iter().flatten().flatten();
    inside(systems)
        .flat_map(|system| inside(&system.path().join("deploy")))
        .any(|deployment| {
            let file = deployment.path().join(POLICY.trim_start_matches('/'));
            std::fs::read_to_string(file).is_ok_and(|text| text == policy)
        })
}

pub(crate) fn preflight(prefer_pkexec: bool) -> Result<()> {
    sys::trusted_system_file(Path::new(HELPER), true).context(tr(
        "Install the administration package of Security from a trusted source",
    ))?;
    if prefer_pkexec || !Path::new("/usr/bin/sudo").exists() {
        sys::trusted_system_file(Path::new(POLICY), false)?;
        let policy = policy_xml();
        if std::fs::read_to_string(POLICY)? != policy {
            let staged = Path::new(crate::memo::STAGED_DEPLOYMENT).exists()
                && in_some_deployment(Path::new("/ostree/deploy"), &policy);
            bail!(if staged {
                tr("Restart the computer to finish updating Security")
            } else {
                tr("The administration package of Security is from another version. Update it.")
            });
        }
    }
    Ok(())
}

/// What `pkexec` says when the password window is closed is neither clear nor translated.
fn told_when_not_authorized(mut out: CmdOutput) -> CmdOutput {
    if matches!(out.code, 126 | 127) && out.stderr.contains("Error executing command as another") {
        out.stderr = tr("The authorization was cancelled or was not granted.").into();
    }
    out
}

impl Request {
    pub(crate) fn filter(change: pause::FilterChange, cfg: &AegisConfig) -> Self {
        Self::Dns {
            change: DnsChange::Filter(change),
            dns: cfg.blocky_dns_server.clone(),
            api: cfg.blocky_api_addr.clone(),
        }
    }

    pub(crate) fn submit(self, prefer_pkexec: bool, env: &dyn SystemEnv) -> Result<CmdOutput> {
        self.submit_streaming(prefer_pkexec, env, &mut |_| {})
    }

    pub(crate) fn submit_streaming(
        self,
        prefer_pkexec: bool,
        env: &dyn SystemEnv,
        on_line: &mut dyn FnMut(&str),
    ) -> Result<CmdOutput> {
        if env.root() != Path::new("/") {
            let caller = Caller {
                uid: env.uid(),
                gid: env.uid(),
                home: env.home_dir(),
                name: "tester".into(),
            };
            let stdout = self.execute(env, Some(&caller))?;
            for line in stdout.lines() {
                on_line(line);
            }
            return Ok(CmdOutput {
                success: true,
                code: 0,
                stdout,
                stderr: String::new(),
            });
        }
        preflight(prefer_pkexec)?;
        let body = serde_json::to_string(&self)?;
        ensure!(body.len() <= LIMIT, tr("Administration request too large"));
        let key = self.key();
        if sys::current_uid() == 0 {
            sys::run_cmd_with_stdin_streaming(HELPER, &[key], &body, on_line)
        } else if prefer_pkexec || !Path::new("/usr/bin/sudo").exists() {
            let args = ["--disable-internal-agent", HELPER, key];
            sys::run_cmd_with_stdin_streaming("/usr/bin/pkexec", &args, &body, on_line)
                .map(told_when_not_authorized)
        } else {
            sys::run_cmd_with_stdin_streaming("/usr/bin/sudo", &["--", HELPER, key], &body, on_line)
        }
    }

    fn execute(self, env: &dyn SystemEnv, caller: Option<&Caller>) -> Result<String> {
        use Request::*;
        let user = || caller.context(tr("This action requires an identified desktop user"));
        match self {
            Dns { change, dns, api } => match change {
                DnsChange::Settings { settings, scope } => {
                    network::dns(env, &settings, scope, &dns, &api)?
                }
                DnsChange::Filter(change) => pause::apply_filter_change(env, change)?,
            },
            OpenSnitch { settings } => network::opensnitch(env, Some(&settings), None)?,
            DeleteRule { filename } => network::opensnitch(env, None, Some(&filename))?,
            Rule { change } => network::rule(env, &change)?,
            Cidr { entries, interface } => network::cidr(env, &entries, &interface)?,
            Sysctl | Coredumps | MacOn | MacOff | Harden | Unharden => {
                platform::hardening(env, self)?
            }
            Lsm => crate::kernel_lsm::apply_boot_plan(env)?,
            AuditOn | AuditOff => {
                crate::edr::integration::audit(env, user()?, matches!(self, AuditOn))?
            }
            Tetragon {
                enforce,
                block,
                token,
            } => crate::edr::integration::tetragon(env, user()?, enforce, block.as_deref(), token)?,
            Setup {
                dns,
                vpn,
                firewall,
                audit,
                sensor,
            } => {
                use std::io::Write;
                let stream_stdout = env.root() == Path::new("/");
                let mut lines = Vec::new();
                let _results = crate::setup::run_streaming(
                    env,
                    user()?,
                    dns,
                    vpn,
                    firewall,
                    audit,
                    sensor,
                    |result| {
                        if let Ok(line) = serde_json::to_string(result) {
                            if stream_stdout {
                                println!("{line}");
                                let _ = std::io::stdout().flush();
                            } else {
                                lines.push(line);
                            }
                        }
                    },
                );
                return Ok(if stream_stdout {
                    String::new()
                } else {
                    lines.join("\n")
                });
            }
            Repair { checks } => {
                let failures = crate::repair::run_as_administrator(&checks, env);
                return Ok(serde_json::to_string(&failures)?);
            }
            Toggle { feature, enable } => crate::toggles::apply_system(feature, enable, env)?,
            Service { action, unit } => {
                validate_service_unit(&unit).map_err(anyhow::Error::msg)?;
                checked(env, "systemctl", &action.systemctl_args(&unit))?;
            }
            BrowserShield { before, after } => {
                crate::edr::apply_browser_shield(env, user()?, &before, &after)?
            }
            Bootstrap { skip_packages } => {
                use crate::provisioner::{AegisProvisioner, ProvisionOptions};
                let options = ProvisionOptions {
                    target_user: user()?.name.clone(),
                    skip_packages,
                    ..Default::default()
                };
                let report = crate::config::AegisConfig::load_system_report(env);
                ensure!(
                    report.diagnostics.is_empty(),
                    tr("Check /etc/aegis/aegis.toml before continuing")
                );
                let cfg = report.config;
                return Ok(serde_json::to_string(&AegisProvisioner::bootstrap(
                    &cfg, env, &options,
                )?)?);
            }
        }
        Ok(String::new())
    }
}

fn decode(key: &str, input: &[u8]) -> Result<Request> {
    ensure!(input.len() <= LIMIT, "Request too large");
    let request: Request =
        serde_json::from_slice(input).context(tr("Invalid administration request"))?;
    ensure!(
        request.key() == key,
        tr("The request does not match the authorized operation")
    );
    ensure!(
        serde_json::to_value(&request)? == serde_json::from_slice::<serde_json::Value>(input)?,
        tr("The request contains invalid fields")
    );
    Ok(request)
}

/// Nobody else can open it: whoever could, would hold it and stop every change.
fn open_lock(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

/// Entry point for the one-shot administrator binary.
pub fn administer(key: &str, uid: Option<u32>) -> Result<String> {
    use std::io::Read;
    ensure!(
        sys::current_uid() == 0,
        tr("Administrator permissions are required")
    );
    let mut buf = Vec::new();
    std::io::stdin()
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut buf)?;
    let request = decode(key, &buf)?;
    let caller = if matches!(
        request,
        Request::AuditOn
            | Request::AuditOff
            | Request::Tetragon { .. }
            | Request::Setup { .. }
            | Request::BrowserShield { .. }
            | Request::Bootstrap { .. }
    ) {
        Some(Caller::lookup(&RealEnv, uid)?)
    } else {
        None
    };
    let lock = open_lock(Path::new(LOCK))?;
    lock.try_lock()
        .context(tr("Another system change is in progress"))?;
    request.execute(&RealEnv, caller.as_ref())
}

/// Asks for a service of the system to be started, stopped or changed.
pub(crate) fn control_service(
    action: ServiceAction,
    unit: &str,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> Result<CmdOutput> {
    let unit = unit.to_owned();
    Request::Service { action, unit }.submit(prefer_pkexec, env)
}

pub(crate) fn checked(env: &dyn SystemEnv, command: &str, args: &[&str]) -> Result<()> {
    let output = env.run_cmd(command, args)?;
    ensure!(
        output.success,
        trf!(
            "{command} failed with code {code}. {error}",
            code = output.code,
            error = output.stderr.trim(),
            command
        )
    );
    Ok(())
}

pub(crate) fn wait_for_blocky(env: &dyn SystemEnv, cfg: &crate::config::AegisConfig) -> Result<()> {
    let ours = pause::is_ours(env);
    for _ in 0..20 {
        if ours {
            if pause::order(env, &["blocking", "status"]).is_ok() {
                return Ok(());
            }
        } else if let Ok((200, body)) =
            env.http_request(&cfg.blocky_api_addr, "GET", "/api/blocking/status")
            && serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .is_some_and(|v| v["enabled"].is_boolean())
        {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    anyhow::bail!(trf!(
        "The Blocky API did not answer in {address}",
        address = cfg.blocky_api_addr
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy_that_waits_for_the_next_boot_is_found() {
        let dir = tempfile::tempdir().unwrap();
        for (deployment, policy) in [("a.0", "old"), ("b.0", "new")] {
            let file = dir
                .path()
                .join("fedora/deploy")
                .join(deployment)
                .join(&POLICY[1..]);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, policy).unwrap();
        }
        std::fs::write(dir.path().join("fedora/deploy/b.0.origin"), "new").unwrap();
        assert!(in_some_deployment(dir.path(), "new"));
        assert!(!in_some_deployment(dir.path(), "newer"));
        assert!(!in_some_deployment(&dir.path().join("none"), "new"));
    }

    #[test]
    fn only_its_owner_can_hold_the_lock_of_the_changes() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let first = open_lock(&path).unwrap();
        assert_eq!(first.metadata().unwrap().mode() & 0o777, 0o600);
        first.try_lock().unwrap();
        assert!(open_lock(&path).unwrap().try_lock().is_err());
        drop(first);
        assert!(open_lock(&path).unwrap().try_lock().is_ok());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(open_lock(&link).is_err());
    }

    #[test]
    fn closing_the_password_window_is_told_in_plain_words() {
        let out = |code, stderr: &str| CmdOutput {
            success: false,
            code,
            stdout: String::new(),
            stderr: stderr.into(),
        };
        let closed = "Error executing command as another user: Not authorized\n\nThis incident has been reported.\n";
        for code in [126, 127] {
            let told = told_when_not_authorized(out(code, closed)).stderr;
            assert!(!told.contains("incident") && !told.is_empty());
        }
        let other = told_when_not_authorized(out(1, "nft: syntax error"));
        assert_eq!(other.stderr, "nft: syntax error");
    }

    #[test]
    fn only_the_authorized_operation_is_accepted() {
        let valid = br#"{"operation":"mac-on"}"#;
        assert!(decode("mac-on", valid).is_ok());
        assert!(decode("mac-off", valid).is_err());
        assert!(decode("mac-on", br#"{"operation":"mac-on","extra":"data"}"#).is_err());
        assert!(decode("dns", br#"{"operation":"dns","command":"invalid"}"#).is_err());
        assert!(decode("unknown", br#"{"operation":"unknown"}"#).is_err());
        assert!(
            decode(
                "delete-rule",
                br#"{"operation":"delete-rule","filename":"x.json","script":"x"}"#
            )
            .is_err()
        );
        assert!(decode("mac-on", &vec![0; LIMIT + 1]).is_err());
        let keys: std::collections::BTreeSet<_> = OPERATIONS.iter().map(|(key, _)| key).collect();
        assert_eq!(keys.len(), OPERATIONS.len());
        assert_eq!(policy_xml().matches("exec.argv1").count(), OPERATIONS.len());
        assert_eq!(
            policy_xml().matches("auth_admin_keep").count(),
            RETAINED.len()
        );
        let dns_req = Request::Dns {
            change: DnsChange::Settings {
                settings: DnsSettings::default(),
                scope: crate::dns_config::DnsApplyScope::FilteringOnly,
            },
            dns: "127.0.0.1:5354".into(),
            api: "127.0.0.1:4000".into(),
        };
        let encoded = serde_json::to_vec(&dns_req).unwrap();
        assert!(decode("dns", &encoded).is_ok());
        let cfg = AegisConfig::default();
        for change in [
            pause::FilterChange::Pause { minutes: 5 },
            pause::FilterChange::Resume,
        ] {
            let encoded = serde_json::to_vec(&Request::filter(change, &cfg)).unwrap();
            assert!(decode("dns", &encoded).is_ok());
        }
    }
}
