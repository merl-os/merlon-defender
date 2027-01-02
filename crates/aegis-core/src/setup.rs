//! What is chosen the first time that somebody uses the computer: the DNS, the VPN, the firewall
//! and the sensors, applied with a single authorization. Each part is the same operation that its page
//! uses to change it later, and one that fails does not stop the others.
use crate::choices::{self, Protection};
use crate::config::AegisConfig;
use crate::dns_config::{
    CuratedBlocklist, CuratedDnsProvider, DnsApplyScope, DnsFilteringSettings, DnsMode,
    DnsResolutionSettings, DnsSettings, DnsUpstream, validate_dns_settings,
};
use crate::env::{RealEnv, SystemEnv};
use crate::l10n::tr;
use crate::model::ActionOutcome;
use crate::system::{Caller, Request};
use crate::vpn_config::{VpnSource, WireGuardProfile};
use crate::{edr, vpn_config};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// What is left out stays as it is.
#[derive(Debug, Default)]
pub struct Choices {
    pub dns: Option<DnsSettings>,
    pub vpn: Option<(VpnSource, WireGuardProfile)>,
    /// Register WARP only after explicit acceptance. A failed registration is a VPN result.
    pub warp_terms_accepted: bool,
    /// OpenSnitch. On, it also starts with the computer, and blocks what nobody answers.
    pub firewall: Option<bool>,
    /// The rules of auditd.
    pub audit: bool,
    /// Tetragon, which only detects: blocking is turned on later, in its page.
    pub sensor: bool,
}

impl Choices {
    /// What the person has seen and does not want.
    pub fn left_out(&self) -> Vec<Protection> {
        [
            (Protection::Dns, self.dns.is_some()),
            (
                Protection::Vpn,
                self.vpn.is_some() || self.warp_terms_accepted,
            ),
            (Protection::Firewall, self.firewall == Some(true)),
            (Protection::Audit, self.audit),
        ]
        .into_iter()
        .filter_map(|(protection, wanted)| (!wanted).then_some(protection))
        .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Part {
    Dns,
    Vpn,
    Audit,
    Sensor,
    Firewall,
}

/// The two DNS presets offered at first boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsChoice {
    Filtered,
    Encrypted,
}

/// Outstanding first-boot choices. Never save a tunnel, keys, a file path or
/// command output in the desktop's autostart configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retry {
    pub dns: Option<DnsChoice>,
    pub warp_terms_accepted: bool,
    pub firewall: Option<bool>,
    pub audit: bool,
    pub sensor: bool,
}

impl Retry {
    /// A file-based VPN cannot be retried without choosing the file again.
    pub fn from_choices(choices: &Choices) -> Option<Self> {
        if choices.vpn.is_some() {
            return None;
        }
        Some(Self {
            dns: choices
                .dns
                .as_ref()
                .map(|settings| match settings.resolution.mode {
                    DnsMode::Blocky => DnsChoice::Filtered,
                    _ => DnsChoice::Encrypted,
                }),
            warp_terms_accepted: choices.warp_terms_accepted,
            firewall: choices.firewall,
            audit: choices.audit,
            sensor: choices.sensor,
        })
    }

    pub fn remaining(mut self, results: &[PartResult]) -> Self {
        for result in results.iter().filter(|result| result.error.is_none()) {
            match result.part {
                Part::Dns => self.dns = None,
                Part::Vpn => self.warp_terms_accepted = false,
                Part::Firewall => self.firewall = None,
                Part::Audit => self.audit = false,
                Part::Sensor => self.sensor = false,
            }
        }
        self
    }

    pub fn save(&self, env: &dyn SystemEnv) -> anyhow::Result<()> {
        if *self == Self::default() {
            return mark_seen(env);
        }
        let data = serde_json::to_string(self)?;
        let text = format!("[General]\nPending=true\nRetry={data}\n");
        crate::local_file::replace(&env.resolve_path(&seen_path(env)), text.as_bytes())?;
        Ok(())
    }

    pub fn load(env: &dyn SystemEnv) -> Option<Self> {
        let text = env.read_file(&seen_path(env)).ok()?;
        if !text.lines().any(|line| line.trim() == "Pending=true") {
            return None;
        }
        let data = text.lines().find_map(|line| line.strip_prefix("Retry="))?;
        serde_json::from_str(data)
            .ok()
            .filter(|retry| *retry != Self::default())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartResult {
    pub part: Part,
    /// Why it could not be done.
    pub error: Option<String>,
}

impl PartResult {
    fn new(part: Part, result: anyhow::Result<()>) -> Self {
        Self {
            part,
            error: result.err().map(|error| format!("{error:#}")),
        }
    }

    /// For the history, which files it with the other changes of the same kind.
    pub fn outcome(&self) -> ActionOutcome {
        let id = match self.part {
            Part::Dns => "dns-setup",
            Part::Vpn => "vpn-setup",
            Part::Audit => "edr-setup-audit",
            Part::Sensor => "edr-setup-tetragon",
            Part::Firewall => "opensnitch-setup",
        };
        ActionOutcome {
            action_id: id.into(),
            success: self.error.is_none(),
            message: self.error.clone().unwrap_or_default(),
        }
    }
}

/// Blocks ads, trackers and malware in this computer. The one that is recommended: a list that
/// seldom breaks a website.
pub fn filtered_dns() -> DnsSettings {
    DnsSettings {
        filtering: DnsFilteringSettings {
            curated: Some(CuratedBlocklist::HageziNormal),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Encrypted and against malware, but without filtering here: it downloads nothing.
pub fn encrypted_dns() -> DnsSettings {
    DnsSettings {
        resolution: DnsResolutionSettings {
            mode: DnsMode::DirectDot,
            upstream: DnsUpstream::single(CuratedDnsProvider::Quad9),
            ..Default::default()
        },
        filtering: DnsFilteringSettings::disabled(),
    }
}

/// The entry that opens the assistant with the first session looks here.
fn seen_path(env: &dyn SystemEnv) -> PathBuf {
    env.env_var("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|folder| folder.is_absolute())
        .unwrap_or_else(|| env.home_dir().join(".config"))
        .join("aegis-setuprc")
}

/// The assistant does not open by itself again.
pub fn mark_seen(env: &dyn SystemEnv) -> anyhow::Result<()> {
    env.write_file(&seen_path(env), "[General]\nPending=false\n", 0o600)
}

/// Whether the assistant has opened by itself with this session, or will do it with the next one.
/// Only Plasma understands its entry.
pub fn is_pending(env: &dyn SystemEnv, desktop: &str) -> bool {
    const ENTRY: &str = "/etc/xdg/autostart/io.aegis.Setup.desktop";
    let seen = |text: String| text.lines().any(|line| line.trim() == "Pending=false");
    desktop.split(':').any(|name| name == "KDE")
        && env.path_exists(Path::new(ENTRY))
        && !env.read_file(&seen_path(env)).is_ok_and(seen)
}

pub fn apply(
    choices: Choices,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
) -> Result<Vec<PartResult>, String> {
    apply_with_env_and_progress(choices, cfg, prefer_pkexec, &RealEnv, &mut |_| {})
}

pub fn apply_with_progress(
    choices: Choices,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    on_part: &mut dyn FnMut(&PartResult),
) -> Result<Vec<PartResult>, String> {
    apply_with_env_and_progress(choices, cfg, prefer_pkexec, &RealEnv, on_part)
}

/// An error means that nothing was done, for example because it was not authorized.
pub fn apply_with_env(
    choices: Choices,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> Result<Vec<PartResult>, String> {
    apply_with_env_and_progress(choices, cfg, prefer_pkexec, env, &mut |_| {})
}

/// Same as [`apply_with_env`], notifying `on_part` as each protection finishes.
pub fn apply_with_env_and_progress(
    choices: Choices,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
    on_part: &mut dyn FnMut(&PartResult),
) -> Result<Vec<PartResult>, String> {
    let Choices {
        dns,
        mut vpn,
        warp_terms_accepted,
        firewall,
        mut audit,
        sensor,
    } = choices;
    if let Some(settings) = &dns {
        validate_dns_settings(settings)?;
    }
    // A preparation failure belongs to its own row, just like a failure in the
    // privileged helper. Send the remaining choices in one authorization.
    let mut results = Vec::new();
    let mut failed = |part, error| {
        let result = PartResult {
            part,
            error: Some(error),
        };
        on_part(&result);
        results.push(result);
    };
    if warp_terms_accepted {
        vpn = match vpn_config::register_warp(warp_terms_accepted, cfg, env) {
            Ok(profile) => Some((VpnSource::Warp, profile)),
            Err(error) => {
                failed(Part::Vpn, error);
                None
            }
        };
    }
    if vpn.is_some()
        && let Err(error) = vpn_config::ensure_bypass_slice(cfg, env)
    {
        failed(Part::Vpn, error.to_string());
        vpn = None;
    }
    if audit && let Err(error) = create_watched_folders(env) {
        failed(Part::Audit, error.to_string());
        audit = false;
    }
    let token = sensor
        .then(|| edr::integration::pairing_token(env))
        .and_then(|result| result.map_err(|error| failed(Part::Sensor, error)).ok());
    if dns.is_none() && vpn.is_none() && firewall.is_none() && !audit && token.is_none() {
        return Ok(results);
    }
    crate::watch_guard::begin_maintenance_window_with_env(
        300,
        tr("Setting up the protections"),
        env,
    );
    let request = Request::Setup {
        dns,
        vpn: vpn.map(|(source, profile)| VpnChange { source, profile }),
        firewall,
        audit,
        sensor: token,
    };
    let mut streamed = Vec::new();
    let out = request
        .submit_streaming(prefer_pkexec, env, &mut |line| {
            let trimmed = line.trim();
            if trimmed.starts_with('{')
                && let Ok(result) = serde_json::from_str::<PartResult>(trimmed)
            {
                on_part(&result);
                streamed.push(result);
            }
        })
        .map_err(|error| crate::trf!("The change could not be authorized. {error}", error))?;
    if !out.success {
        return Err(crate::trf!(
            "The protections could not be set up. {error}",
            error = out.stderr.trim()
        ));
    }
    if streamed.is_empty() && !out.stdout.trim().is_empty() {
        let applied: Vec<PartResult> =
            serde_json::from_str(&out.stdout).map_err(|error| error.to_string())?;
        for result in &applied {
            on_part(result);
        }
        streamed = applied;
    }
    results.extend(streamed);
    results.sort_by_key(|result| result.part);
    for result in results.iter().filter(|result| result.error.is_none()) {
        let decide = |protection, wanted| choices::decide(protection, wanted, env);
        match result.part {
            Part::Dns => decide(Protection::Dns, true),
            Part::Vpn => decide(Protection::Vpn, true),
            Part::Audit => decide(Protection::Audit, true),
            Part::Sensor => {}
            Part::Firewall => {
                let on = firewall == Some(true);
                decide(Protection::Firewall, on);
                if on {
                    decide(Protection::Blocking, true);
                }
            }
        }
    }
    Ok(results)
}

/// auditd only watches the contents of the folders that already exist, and in a new account
/// they do not: without this, the keys that are saved later would be left out.
fn create_watched_folders(env: &dyn SystemEnv) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let home = env.home_dir();
    for (folder, mode) in [
        (".ssh", 0o700),
        (".config/autostart", 0o700),
        (".config/systemd/user", 0o700),
        (".local/bin", 0o755),
    ] {
        let path = env.resolve_path(&home.join(folder));
        if !path.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(mode)
                .create(path)?;
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VpnChange {
    source: VpnSource,
    profile: WireGuardProfile,
}

/// In the administration helper. The DNS goes first, for the VPN to know whether to leave it
/// alone, and Tetragon after it, for its download to go through the VPN. The firewall is the last
/// one, for it not to ask about what the others download.
///
/// Emits each [`PartResult`] via `on_part` as soon as that part finishes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_streaming(
    env: &dyn SystemEnv,
    caller: &Caller,
    dns: Option<DnsSettings>,
    vpn: Option<VpnChange>,
    firewall: Option<bool>,
    audit: bool,
    sensor: Option<String>,
    mut on_part: impl FnMut(&PartResult),
) -> Vec<PartResult> {
    let mut results = Vec::new();
    let filter = dns
        .as_ref()
        .is_some_and(|settings| settings.resolution.mode == DnsMode::Blocky);
    let has_vpn = vpn.is_some();
    let mut deferred_dns = false;
    if let Some(settings) = dns {
        let cfg = AegisConfig::load_system_report(env).config;
        let applied = crate::system::apply_dns(
            env,
            &settings,
            DnsApplyScope::Full,
            &cfg.blocky_dns_server,
            &cfg.blocky_api_addr,
        );
        // If Blocky will be restarted after VPN, defer emitting DNS until that restart settles.
        deferred_dns = applied.is_ok() && filter && has_vpn && env.root() == Path::new("/");
        let result = PartResult::new(Part::Dns, applied);
        if !deferred_dns {
            on_part(&result);
        }
        results.push(result);
    }
    if let Some(change) = vpn {
        let connected = vpn_config::install_tunnel(env, caller, change.source, &change.profile);
        // Changing the route cuts the first download of the lists, and until it is tried again,
        // after a minute, nothing would be blocked.
        if connected.is_ok() && deferred_dns {
            let restarted =
                crate::system::checked(env, "systemctl", &["restart", "blocky.service"]);
            results[0] = PartResult::new(Part::Dns, restarted);
            on_part(&results[0]);
        } else if deferred_dns {
            on_part(&results[0]);
        }
        let result = PartResult::new(Part::Vpn, connected);
        on_part(&result);
        results.push(result);
    }
    if audit {
        let watched = edr::integration::audit(env, caller, true);
        let result = PartResult::new(Part::Audit, watched);
        on_part(&result);
        results.push(result);
    }
    if let Some(token) = sensor {
        let started = edr::integration::tetragon(env, caller, false, None, token)
            .and_then(|()| edr::integration::start_tetragon(env));
        let result = PartResult::new(Part::Sensor, started);
        on_part(&result);
        results.push(result);
    }
    if let Some(on) = firewall {
        let changed = crate::system::switch_firewall(env, on);
        let result = PartResult::new(Part::Firewall, changed);
        on_part(&result);
        results.push(result);
    }
    results
}
