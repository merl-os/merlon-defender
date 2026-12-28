//! Who asks about the new connections. The daemon only talks to one interface at a time.
use super::{OPENSNITCH_CONFIG_PATH, OpenSnitchAction, Protocol, parse_opensnitch_settings};
use crate::env::SystemEnv;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Asker {
    /// The monitor of Security.
    Security,
    /// The program of OpenSnitch itself, `opensnitch-ui`.
    OpenSnitch,
}

/// What a rule says. Only root can read its file, but the daemon tells it to who asks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownRule {
    pub name: String,
    pub enabled: bool,
    /// `allow`, `deny` or `reject`.
    pub action: String,
    pub duration: String,
    /// The program it is about. Without it, all of them.
    pub path: Option<String>,
    pub flatpak: Option<String>,
    /// Where it connects to: a name, an address or a network. Without it, everywhere.
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<String>,
    #[serde(default)]
    pub protocol: Option<Protocol>,
    /// Also if another rule blocks it.
    #[serde(default)]
    pub precedence: bool,
    /// Security added it for a service of the system, without asking.
    #[serde(default)]
    pub service: bool,
    /// It has other conditions too.
    pub more: bool,
    /// This is all that it says, so it can be written again from here.
    #[serde(default)]
    pub whole: bool,
}

/// What the monitor leaves written while the daemon is connected to it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attended {
    /// Process of the monitor, which could not take this away if it was killed.
    pub monitor: u32,
    pub rules: Vec<KnownRule>,
}

impl Attended {
    fn path(env: &dyn SystemEnv) -> Option<PathBuf> {
        env.env_var("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join("aegis/firewall.json"))
    }

    pub fn save(&self, env: &dyn SystemEnv) -> io::Result<()> {
        let path = Self::path(env).ok_or(io::ErrorKind::NotFound)?;
        crate::local_file::replace(&path, &serde_json::to_vec(self)?)
    }

    pub fn forget(env: &dyn SystemEnv) {
        if let Some(path) = Self::path(env) {
            let _ = std::fs::remove_file(path);
        }
    }

    /// `None` if Security is not the one that asks.
    pub fn load(env: &dyn SystemEnv) -> Option<Self> {
        let attended: Self = serde_json::from_str(&env.read_file(&Self::path(env)?).ok()?).ok()?;
        let name = PathBuf::from(format!("/proc/{}/comm", attended.monitor));
        let running = env
            .read_file(&name)
            .is_ok_and(|n| n.trim() == "aegis-watchd");
        running.then_some(attended)
    }
}

pub fn who_asks(env: &dyn SystemEnv) -> Option<Asker> {
    if env.process_runs("opensnitch-ui") {
        Some(Asker::OpenSnitch)
    } else {
        Attended::load(env).map(|_| Asker::Security)
    }
}

/// Whether it is too soon to ask. A distribution brings the firewall on, letting everything
/// through, and the assistant of the first session tells what it does and turns the blocking on.
/// Until then the questions would come without an explanation, and on top of it.
pub fn waits_for_setup(env: &dyn SystemEnv, desktop: &str) -> bool {
    env.read_file(Path::new(OPENSNITCH_CONFIG_PATH))
        .is_ok_and(|raw| parse_opensnitch_settings(&raw).default_action == OpenSnitchAction::Allow)
        && crate::setup::is_pending(env, desktop)
}

/// `waits_for_setup` in this session.
pub(crate) fn is_waiting(env: &dyn SystemEnv) -> bool {
    desktop_of_session(env).is_some_and(|desktop| waits_for_setup(env, &desktop))
}

/// The name of the desktop, or `None` without one. The systemd of the person knows it: the monitor
/// starts before it, with an environment that does not tell.
pub fn desktop_of_session(env: &dyn SystemEnv) -> Option<String> {
    let out = env
        .run_cmd("systemctl", &["--user", "show-environment"])
        .ok()?;
    desktop_in(&out.stdout).map(str::to_owned)
}

fn desktop_in(environment: &str) -> Option<&str> {
    let value = |name: &str| {
        let mut lines = environment.lines();
        lines.find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
    };
    value("WAYLAND_DISPLAY").or(value("DISPLAY"))?;
    Some(value("XDG_CURRENT_DESKTOP").unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_of_the_desktop_needs_a_screen() {
        assert_eq!(desktop_in(""), None);
        assert_eq!(desktop_in("XDG_CURRENT_DESKTOP=KDE\nMY_DISPLAY=:0\n"), None);
        let of_plasma = "WAYLAND_DISPLAY=wayland-0\nXDG_CURRENT_DESKTOP=KDE\n";
        assert_eq!(desktop_in(of_plasma), Some("KDE"));
        assert_eq!(desktop_in("DISPLAY=:0\n"), Some(""));
    }
}
