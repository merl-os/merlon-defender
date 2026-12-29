use super::policy::{
    CARGO_PROGRAMS, CLOUD_PROGRAMS, GIT_PROGRAMS, NPM_PROGRAMS, PYPI_PROGRAMS, SSH_PROGRAMS,
    VAULT_PROGRAMS, is_listed, is_low_sensitivity_ssh_suffix,
};
use super::{EdrAlert, EdrSource};
use crate::model::Severity;
use chrono::Local;

/// What a process is known to be.
#[derive(Clone, Copy, Debug)]
pub struct Process<'a> {
    pub pid: u32,
    /// What it calls itself, which is only to tell it.
    pub comm: &'a str,
    /// Where it says that its program is, which is only to tell it too.
    pub exe: &'a str,
    /// The Flatpak application that it belongs to.
    pub flatpak: Option<&'a str>,
    /// The name of its program, if it is one that the administrator has installed.
    pub program: Option<&'a str>,
}

/// What is worth stealing in a personal folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Secret<'a> {
    Wallet,
    /// The data of a Flatpak application.
    Application(&'a str),
    Browser,
    /// What it is, and which programs read it.
    Credentials(&'static str, &'static [&'static str]),
}

impl<'a> Secret<'a> {
    pub fn of(path: &'a str, home: &str) -> Option<Self> {
        let inside = path.strip_prefix(home)?.strip_prefix('/')?;
        if inside.starts_with(".local/share/aegis/keyrings") {
            return Some(Self::Wallet);
        }
        if let Some(rest) = inside.strip_prefix(".var/app/") {
            let application = rest.split('/').next().filter(|id| id.contains('.'));
            return application.map(Self::Application);
        }
        let browser = [
            ".config/chromium/",
            ".config/google-chrome/",
            ".config/BraveSoftware/",
            ".mozilla/",
            ".librewolf/",
            ".config/mozilla/",
        ];
        if browser.iter().any(|dir| inside.starts_with(dir)) {
            return super::events::is_browser_secret(path).then_some(Self::Browser);
        }
        if inside.starts_with(".ssh/") {
            // Public keys and known_hosts are read by anything that connects.
            return (!is_low_sensitivity_ssh_suffix(path))
                .then_some(Self::Credentials("SSH private keys/config", SSH_PROGRAMS));
        }
        Some(
            if [".aws/", ".kube/"]
                .iter()
                .any(|dir| inside.starts_with(dir))
            {
                Self::Credentials("Cloud/Kubernetes credentials", CLOUD_PROGRAMS)
            } else if [".git-credentials", ".netrc"].contains(&inside) {
                Self::Credentials("Git/Netrc credentials", GIT_PROGRAMS)
            } else if inside.starts_with(".cargo/credentials") {
                Self::Credentials("Cargo registry credentials", CARGO_PROGRAMS)
            } else if inside == ".pypirc" {
                Self::Credentials("PyPI credentials", PYPI_PROGRAMS)
            } else if inside == ".npmrc" {
                Self::Credentials("NPM credentials", NPM_PROGRAMS)
            } else {
                return None;
            },
        )
    }

    fn is_for(&self, process: &Process) -> bool {
        let listed = |list| {
            process
                .program
                .is_some_and(|program| is_listed(list, program))
        };
        match self {
            Self::Wallet => listed(VAULT_PROGRAMS),
            Self::Application(id) => process.flatpak == Some(*id) || listed(VAULT_PROGRAMS),
            Self::Browser => false,
            Self::Credentials(_, programs) => listed(programs) || listed(VAULT_PROGRAMS),
        }
    }
}

/// Extracts the Flatpak app ID if a process is running inside `app-flatpak-<id>-*.scope`.
pub(super) fn extract_flatpak_id_from_cgroup(cgroup: &str) -> Option<String> {
    for line in cgroup.lines() {
        if let Some(idx) = line.find("app-flatpak-") {
            let after = &line[idx + "app-flatpak-".len()..];
            let scope = after.split('/').next().unwrap_or(after);
            let stripped = scope.strip_suffix(".scope").unwrap_or(scope);
            if let Some((app_id, _suffix)) = stripped.rsplit_once('-')
                && app_id.contains('.')
            {
                return Some(app_id.to_string());
            }
        }
    }
    None
}

/// Evaluates whether a process that has `target_path` open should trigger a cross-vault
/// (`AEGIS-EDR-001`), unauthorized wallet (`AEGIS-EDR-002`), or developer/cloud credential theft
/// (`AEGIS-EDR-006`) alert.
pub fn evaluate_fd_access(
    process: &Process,
    target_path: &str,
    home_str: &str,
) -> Option<EdrAlert> {
    let secret = Secret::of(target_path, home_str)?;
    if secret.is_for(process) {
        return None;
    }
    let Process { pid, comm, exe, .. } = *process;
    let alert = |id: String, severity, rule: &str, summary, recommended_action| EdrAlert {
        id,
        timestamp: Local::now().format("%H:%M:%S").to_string(),
        severity,
        source: EdrSource::LiveHeuristic,
        rule_id: rule.into(),
        pid: Some(pid),
        process_name: comm.to_string(),
        exe_path: exe.to_string(),
        target_path: target_path.to_string(),
        summary,
        detail: format!("exe={exe} -> {target_path}"),
        recommended_action,
    };
    let credentials = |severity, kind: &str| {
        alert(
            format!("edr-cred-{pid}-{comm}"),
            severity,
            "AEGIS-EDR-006",
            format!("Credential access: `{comm}` (PID {pid}) opened {kind}"),
            format!(
                "Verify if `{comm}` legitimately needed {kind}; otherwise `kill -9 {pid}` and rotate keys"
            ),
        )
    };
    Some(match secret {
        Secret::Wallet => alert(
            format!("edr-wallet-{pid}-{comm}"),
            Severity::Critical,
            "AEGIS-EDR-002",
            format!("Unauthorized process `{comm}` (PID {pid}) accessing oo7 Master Wallet"),
            format!("Inspect or terminate PID {pid} (`kill -9 {pid}`)"),
        ),
        Secret::Application(victim) => {
            let caller = match process.flatpak {
                Some(other) => format!("Flatpak `{other}`"),
                None => format!("unattributed process `{comm}`"),
            };
            alert(
                format!("edr-xvault-{pid}-{victim}"),
                Severity::Critical,
                "AEGIS-EDR-001",
                format!("Cross-vault access: {caller} (PID {pid}) opened `{victim}` data"),
                format!(
                    "Review PID {pid}, terminate if unexpected (`kill -9 {pid}`), or lock `{victim}` vault"
                ),
            )
        }
        Secret::Browser => credentials(Severity::Warn, "browser profile"),
        Secret::Credentials(kind, _) => credentials(Severity::Critical, kind),
    })
}
